//! Green Power cluster (0x0021) command payload codecs.
//!
//! Only the ZCL payload (after the ZCL header) is handled here. Directions
//! follow the GP spec: a proxy implements the GP *client* side, so it
//! receives server→client commands ([`client_cmd`]) from sinks and sends
//! client→server commands ([`server_cmd`]) to sinks.
//!
//! Decoders are strict (trailing bytes are rejected) to match zigpy.

pub mod attr;
pub mod client_cmd;
pub mod exit_mode;
pub mod functionality;
pub mod server_cmd;
pub mod status;

use crate::{
    Error,
    Result,
    codec::{Reader, Writer, flag},
    types::{ApplicationId, CommunicationMode, GpdId, IeeeAddress, KeyType, SecurityLevel},
};
use zigbee_crypto::AesKey;

/// Green Power cluster revision implemented by this crate (GP 1.1).
pub const GP_CLUSTER_REVISION: u16 = 1;
/// Lowest RSSI, dBm, reported as Excellent by [`GppGpdLink::from_rssi`].
pub const LQ_EXCELLENT_DBM: i16 = -70;
/// Lowest RSSI, dBm, reported as High by [`GppGpdLink::from_rssi`].
pub const LQ_HIGH_DBM: i16 = -85;
/// Lowest RSSI, dBm, reported as Moderate by [`GppGpdLink::from_rssi`].
pub const LQ_MODERATE_DBM: i16 = -95;

/// The low three bits of an options field: the GPD `ApplicationID`.
const APPLICATION_ID_MASK: u8 = 0x07;
/// The payload length that marks an unspecified GPD command payload.
const UNSPECIFIED_PAYLOAD: u8 = 0xFF;

/// GPP → GPD link field (RSSI and link quality, GP spec Figure 27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime and the golden-vector tests build the link byte as `GppGpdLink(n)` and read `.0`"
)]
pub struct GppGpdLink(pub u8);

impl GppGpdLink {
    /// The Link quality sub-field (bits 6-7).
    const QUALITY_MASK: u8 = 0xC0;
    /// Shift of the Link quality sub-field.
    const QUALITY_SHIFT: u32 = 6;
    /// The RSSI sub-field (bits 0-5).
    const RSSI_MASK: u8 = 0x3F;
    /// The RSSI offset of the encoding, dB.
    const RSSI_OFFSET: i16 = 110;

    /// Build the link byte from an RSSI in dBm alone, for radios whose LQI is
    /// itself derived from RSSI.
    ///
    /// The Link quality sub-field is vendor-specific (Table 32). Under GP
    /// 1.1.1 A.3.6.3.1 every step below Excellent adds 32 ms to the
    /// tunnelling delay, and sinks elect the `TempMaster` by Link quality
    /// first, so it must be on the scale other stacks use. Measured on air
    /// (channel 15, 2026-11-14): IKEA proxies reported -60 and -50 dBm as
    /// Excellent, -82 dBm as High and -86 dBm as Moderate; a Tuya plug
    /// reported -96..-88 dBm as High. The bands are therefore Excellent at
    /// [`LQ_EXCELLENT_DBM`] and above, High at [`LQ_HIGH_DBM`], Moderate at
    /// [`LQ_MODERATE_DBM`], Poor below.
    #[inline]
    #[must_use = "the link byte is only built"]
    pub const fn from_rssi(rssi_dbm: i16) -> Self {
        let quality: u8 = match rssi_dbm {
            LQ_EXCELLENT_DBM.. => 0b11,
            LQ_HIGH_DBM.. => 0b10,
            LQ_MODERATE_DBM.. => 0b01,
            _ => 0b00,
        };
        Self(Self::rssi_field(rssi_dbm) | (quality << Self::QUALITY_SHIFT))
    }

    /// Build the link byte from an RSSI in dBm and an 802.15.4 LQI (0-255).
    ///
    /// RSSI is capped to −109..=+8 dBm, offset by 110 and halved; the
    /// 2-bit link quality is the LQI quartile.
    #[inline]
    #[must_use = "the link byte is only built"]
    pub const fn from_rssi_lqi(rssi_dbm: i8, lqi: u8) -> Self {
        Self(Self::rssi_field(i16::from(rssi_dbm)) | (lqi & Self::QUALITY_MASK))
    }

    /// Link quality (0 poor .. 3 excellent).
    #[inline]
    #[must_use = "the link quality is only read"]
    pub const fn link_quality(self) -> u8 { self.0 >> Self::QUALITY_SHIFT }

    /// Encoded RSSI part converted back to dBm.
    #[inline]
    #[must_use = "the RSSI is only read"]
    pub const fn rssi_dbm(self) -> i16 {
        i16::from(self.0 & Self::RSSI_MASK).saturating_mul(2).saturating_sub(Self::RSSI_OFFSET)
    }

    /// The RSSI sub-field: `rssi_dbm` capped to −109..=+8 dBm, offset by
    /// 110 and halved.
    const fn rssi_field(rssi_dbm: i16) -> u8 {
        let halved = i16::midpoint(rssi_dbm.clamp(-109, 8), Self::RSSI_OFFSET);
        u8::try_from(halved).unwrap_or_default() & Self::RSSI_MASK
    }
}

/// Optional proxy information attached to (Commissioning) Notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime matches the three proxy information forms without a wildcard arm"
)]
pub enum ProxyInfo {
    /// `RxAfterTx` without proxy info: GPP short address and distance.
    Distance {
        /// GPP distance to the GPD.
        distance:  u8,
        /// Short address of the forwarding proxy.
        gpp_short: u16,
    },
    /// Proxy info present: GPP short address and GPP-GPD link.
    Link {
        /// Short address of the forwarding proxy.
        gpp_short: u16,
        /// Link quality of the received GPDF.
        link:      GppGpdLink,
    },
    /// No proxy information (`RxAfterTx` must be false).
    None,
}

impl ProxyInfo {
    /// Whether the options field announces the proxy information.
    const fn proxy_info_present(self) -> bool { matches!(self, Self::Link { gpp_short: _, link: _ }) }

    /// Decode the proxy information the options announce.
    const fn read(reader: &mut Reader<'_>, proxy_info_present: bool, rx_after_tx: bool) -> Result<Self> {
        if proxy_info_present {
            let gpp_short = reader.u16()?;
            Ok(Self::Link { gpp_short, link: GppGpdLink(reader.u8()?) })
        } else if rx_after_tx {
            let gpp_short = reader.u16()?;
            Ok(Self::Distance { distance: reader.u8()?, gpp_short })
        } else {
            Ok(Self::None)
        }
    }

    /// [`Error::Unsupported`] unless the form fits `rx_after_tx`: the
    /// distance form only with it, no proxy information only without it.
    const fn validate(self, rx_after_tx: bool) -> Result<()> {
        let valid = match self {
            Self::Distance { distance: _, gpp_short: _ } => rx_after_tx,
            Self::Link { gpp_short: _, link: _ } => true,
            Self::None => !rx_after_tx,
        };
        if valid { Ok(()) } else { Err(Error::Unsupported) }
    }

    /// Encode the proxy information.
    const fn write(self, writer: &mut Writer<'_>) -> Result<()> {
        match self {
            Self::Distance { distance, gpp_short } => {
                writer.u16(gpp_short)?;
                writer.u8(distance)
            },
            Self::Link { gpp_short, link } => {
                writer.u16(gpp_short)?;
                writer.u8(link.0)
            },
            Self::None => Ok(()),
        }
    }
}

/// GP Notification (client → server 0x00).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime, kufuchs1/pmg24_rust and the golden-vector tests build it with struct literals"
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per option bit of the command; zigbee-runtime and kufuchs1/pmg24_rust set them by name"
)]
pub struct Notification<'payload> {
    /// Also sent to a commissioned group.
    pub also_commissioned_group: bool,
    /// Also sent to the derived group.
    pub also_derived_group:      bool,
    /// Also sent in unicast.
    pub also_unicast:            bool,
    /// Proxy is bidirectional-capable.
    pub bidirectional_cap:       bool,
    /// GPD `CommandID`.
    pub command_id:              u8,
    /// Security frame counter, or MAC sequence number for level 0.
    pub frame_counter:           u32,
    /// GPD identity.
    pub gpd_id:                  GpdId,
    /// Key type of the GPDF.
    pub key_type:                KeyType,
    /// GPD command payload (`None` = unspecified, 0xFF length).
    pub payload:                 Option<&'payload [u8]>,
    /// Proxy information.
    pub proxy_info:              ProxyInfo,
    /// `RxAfterTx` of the GPDF.
    pub rx_after_tx:             bool,
    /// Security level of the GPDF.
    pub security_level:          SecurityLevel,
    /// `gpTxQueue` full for this GPD.
    pub tx_queue_full:           bool,
}

impl<'payload> Notification<'payload> {
    /// Options: also commissioned group.
    const ALSO_COMMISSIONED_GROUP: u16 = 1 << 5_u32;
    /// Options: also derived group.
    const ALSO_DERIVED_GROUP: u16 = 1 << 4_u32;
    /// Options: also unicast.
    const ALSO_UNICAST: u16 = 1 << 3_u32;
    /// Options: bidirectional capability.
    const BIDIRECTIONAL_CAP: u16 = 1 << 13_u32;
    /// Options: shift of the key type sub-field (bits 8-10).
    const KEY_TYPE_SHIFT: u32 = 8;
    /// Options: proxy information present.
    const PROXY_INFO_PRESENT: u16 = 1 << 14_u32;
    /// Options: `RxAfterTx`.
    const RX_AFTER_TX: u16 = 1 << 11_u32;
    /// Options: shift of the security level sub-field (bits 6-7).
    const SECURITY_LEVEL_SHIFT: u32 = 6;
    /// Options: `gpTxQueue` full.
    const TX_QUEUE_FULL: u16 = 1 << 12_u32;

    /// Strictly decode a GP Notification payload.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for an
    /// unsupported `ApplicationID` or key type.
    #[inline]
    pub const fn decode(buf: &'payload [u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u16()?;
        let gpd_id = reader.gpd_id(ApplicationId::from_bits(options.truncate())?)?;
        let rx_after_tx = options & Self::RX_AFTER_TX != 0;
        let frame_counter = reader.u32()?;
        let command_id = reader.u8()?;
        let payload = read_payload(&mut reader)?;
        let proxy_info = ProxyInfo::read(&mut reader, options & Self::PROXY_INFO_PRESENT != 0, rx_after_tx)?;
        reader.finish()?;
        Ok(Self {
            also_commissioned_group: options & Self::ALSO_COMMISSIONED_GROUP != 0,
            also_derived_group: options & Self::ALSO_DERIVED_GROUP != 0,
            also_unicast: options & Self::ALSO_UNICAST != 0,
            bidirectional_cap: options & Self::BIDIRECTIONAL_CAP != 0,
            command_id,
            frame_counter,
            gpd_id,
            key_type: KeyType::from_bits((options >> Self::KEY_TYPE_SHIFT).truncate())?,
            payload,
            proxy_info,
            rx_after_tx,
            security_level: SecurityLevel::from_bits((options >> Self::SECURITY_LEVEL_SHIFT).truncate()),
            tx_queue_full: options & Self::TX_QUEUE_FULL != 0,
        })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` or the payload length field is too
    /// small and [`Error::Unsupported`] when the proxy information does not
    /// fit `rx_after_tx`.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        self.proxy_info.validate(self.rx_after_tx)?;
        let mut writer = Writer::new(out);
        writer.u16(self.options())?;
        writer.gpd_id(&self.gpd_id)?;
        writer.u32(self.frame_counter)?;
        writer.u8(self.command_id)?;
        write_payload(&mut writer, self.payload)?;
        self.proxy_info.write(&mut writer)?;
        Ok(writer.len())
    }

    /// Encode the options word.
    #[inline]
    #[must_use = "the options word is only built"]
    pub fn options(&self) -> u16 {
        u16::from(u8::from(self.gpd_id.application_id()))
            | flag(self.also_unicast, Self::ALSO_UNICAST)
            | flag(self.also_derived_group, Self::ALSO_DERIVED_GROUP)
            | flag(self.also_commissioned_group, Self::ALSO_COMMISSIONED_GROUP)
            | (u16::from(u8::from(self.security_level)) << Self::SECURITY_LEVEL_SHIFT)
            | (u16::from(u8::from(self.key_type)) << Self::KEY_TYPE_SHIFT)
            | flag(self.rx_after_tx, Self::RX_AFTER_TX)
            | flag(self.tx_queue_full, Self::TX_QUEUE_FULL)
            | flag(self.bidirectional_cap, Self::BIDIRECTIONAL_CAP)
            | flag(self.proxy_info.proxy_info_present(), Self::PROXY_INFO_PRESENT)
    }
}

/// GP Commissioning Notification (client → server 0x04).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the golden-vector tests (tests/zigpy_vectors.rs) build it with struct literals"
)]
pub struct CommissioningNotification<'payload> {
    /// Proxy is bidirectional-capable.
    pub bidirectional_cap: bool,
    /// GPD `CommandID`.
    pub command_id:        u8,
    /// Security frame counter, or MAC sequence number for level 0.
    pub frame_counter:     u32,
    /// GPD identity.
    pub gpd_id:            GpdId,
    /// Key type the proxy used / would use.
    pub key_type:          KeyType,
    /// GPD command payload (`None` = unspecified).
    pub payload:           Option<&'payload [u8]>,
    /// Proxy information.
    pub proxy_info:        ProxyInfo,
    /// `RxAfterTx` of the GPDF.
    pub rx_after_tx:       bool,
    /// Security processing failed; `mic` carries the GPDF MIC and the
    /// command id / payload are forwarded still protected.
    pub security_failed:   Option<u32>,
    /// Security level of the GPDF.
    pub security_level:    SecurityLevel,
}

impl<'payload> CommissioningNotification<'payload> {
    /// Options: bidirectional capability.
    const BIDIRECTIONAL_CAP: u16 = 1 << 10_u32;
    /// Options: shift of the key type sub-field (bits 6-8).
    const KEY_TYPE_SHIFT: u32 = 6;
    /// Options: proxy information present.
    const PROXY_INFO_PRESENT: u16 = 1 << 11_u32;
    /// Options: `RxAfterTx`.
    const RX_AFTER_TX: u16 = 1 << 3_u32;
    /// Options: security processing failed (the MIC follows).
    const SECURITY_FAILED: u16 = 1 << 9_u32;
    /// Options: shift of the security level sub-field (bits 4-5).
    const SECURITY_LEVEL_SHIFT: u32 = 4;

    /// Strictly decode a GP Commissioning Notification payload.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for an
    /// unsupported `ApplicationID` or key type.
    #[inline]
    pub const fn decode(buf: &'payload [u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u16()?;
        let gpd_id = reader.gpd_id(ApplicationId::from_bits(options.truncate())?)?;
        let rx_after_tx = options & Self::RX_AFTER_TX != 0;
        let frame_counter = reader.u32()?;
        let command_id = reader.u8()?;
        let payload = read_payload(&mut reader)?;
        let proxy_info = ProxyInfo::read(&mut reader, options & Self::PROXY_INFO_PRESENT != 0, rx_after_tx)?;
        let security_failed = if options & Self::SECURITY_FAILED != 0 { Some(reader.u32()?) } else { None };
        reader.finish()?;
        Ok(Self {
            bidirectional_cap: options & Self::BIDIRECTIONAL_CAP != 0,
            command_id,
            frame_counter,
            gpd_id,
            key_type: KeyType::from_bits((options >> Self::KEY_TYPE_SHIFT).truncate())?,
            payload,
            proxy_info,
            rx_after_tx,
            security_failed,
            security_level: SecurityLevel::from_bits((options >> Self::SECURITY_LEVEL_SHIFT).truncate()),
        })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` or the payload length field is too
    /// small and [`Error::Unsupported`] when the proxy information does not
    /// fit `rx_after_tx`.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        self.proxy_info.validate(self.rx_after_tx)?;
        let mut writer = Writer::new(out);
        writer.u16(self.options())?;
        writer.gpd_id(&self.gpd_id)?;
        writer.u32(self.frame_counter)?;
        writer.u8(self.command_id)?;
        write_payload(&mut writer, self.payload)?;
        self.proxy_info.write(&mut writer)?;
        if let Some(mic) = self.security_failed {
            writer.u32(mic)?;
        }
        Ok(writer.len())
    }

    /// Encode the options word.
    #[inline]
    #[must_use = "the options word is only built"]
    pub fn options(&self) -> u16 {
        u16::from(u8::from(self.gpd_id.application_id()))
            | flag(self.rx_after_tx, Self::RX_AFTER_TX)
            | (u16::from(u8::from(self.security_level)) << Self::SECURITY_LEVEL_SHIFT)
            | (u16::from(u8::from(self.key_type)) << Self::KEY_TYPE_SHIFT)
            | flag(self.security_failed.is_some(), Self::SECURITY_FAILED)
            | flag(self.bidirectional_cap, Self::BIDIRECTIONAL_CAP)
            | flag(self.proxy_info.proxy_info_present(), Self::PROXY_INFO_PRESENT)
    }
}

/// Sink addressing carried by a GP Pairing command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairingSink {
    /// Groupcast sink group (derived or commissioned).
    Group(u16),
    /// No sink fields (`RemoveGPD`).
    None,
    /// Unicast sink (full or lightweight unicast).
    Unicast {
        /// Sink IEEE address.
        ieee: IeeeAddress,
        /// Sink NWK address.
        nwk:  u16,
    },
}

/// GP Pairing (server → client 0x01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime, kufuchs1/pmg24_rust and the golden-vector tests build it with struct literals"
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per option bit of the command; zigbee-runtime and kufuchs1/pmg24_rust set them by name"
)]
pub struct Pairing {
    /// `AddSink`.
    pub add_sink:           bool,
    /// Assigned alias.
    pub assigned_alias:     Option<u16>,
    /// Communication mode.
    pub communication_mode: CommunicationMode,
    /// `DeviceID` (present iff `AddSink`).
    pub device_id:          Option<u8>,
    /// GPD security frame counter.
    pub frame_counter:      Option<u32>,
    /// `GPDfixed`.
    pub gpd_fixed:          bool,
    /// GPD identity.
    pub gpd_id:             GpdId,
    /// Groupcast radius.
    pub groupcast_radius:   Option<u8>,
    /// GPD key.
    pub key:                Option<AesKey>,
    /// Key type.
    pub key_type:           KeyType,
    /// GPD MAC sequence number capability (incremental).
    pub mac_seq_cap:        bool,
    /// `RemoveGPD`.
    pub remove_gpd:         bool,
    /// Security level.
    pub security_level:     SecurityLevel,
    /// Sink addressing.
    pub sink:               PairingSink,
}

impl Pairing {
    /// Options: `AddSink`.
    const ADD_SINK: u32 = 1 << 3_u32;
    /// Options: assigned alias present.
    const ALIAS_PRESENT: u32 = 1 << 16_u32;
    /// Options: shift of the communication mode sub-field (bits 5-6).
    const COMMUNICATION_MODE_SHIFT: u32 = 5;
    /// Options: frame counter present.
    const FRAME_COUNTER_PRESENT: u32 = 1 << 14_u32;
    /// Options: `GPDfixed`.
    const GPD_FIXED: u32 = 1 << 7_u32;
    /// Options: key present.
    const KEY_PRESENT: u32 = 1 << 15_u32;
    /// Options: shift of the key type sub-field (bits 11-13).
    const KEY_TYPE_SHIFT: u32 = 11;
    /// Options: MAC sequence number capability.
    const MAC_SEQ_CAP: u32 = 1 << 8_u32;
    /// Options: groupcast radius present.
    const RADIUS_PRESENT: u32 = 1 << 17_u32;
    /// Options: `RemoveGPD`.
    const REMOVE_GPD: u32 = 1 << 4_u32;
    /// Options: shift of the security level sub-field (bits 9-10).
    const SECURITY_LEVEL_SHIFT: u32 = 9;

    /// Strictly decode a GP Pairing payload.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for an
    /// unsupported `ApplicationID` or key type.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u24()?;
        let gpd_id = reader.gpd_id(ApplicationId::from_bits(options.truncate())?)?;
        let add_sink = options & Self::ADD_SINK != 0;
        let remove_gpd = options & Self::REMOVE_GPD != 0;
        let communication_mode = CommunicationMode::from_bits((options >> Self::COMMUNICATION_MODE_SHIFT).truncate());
        let sink = if remove_gpd {
            PairingSink::None
        } else if communication_mode.is_unicast() {
            let ieee = reader.array::<8>()?;
            PairingSink::Unicast { ieee, nwk: reader.u16()? }
        } else {
            PairingSink::Group(reader.u16()?)
        };
        let present = |bit: u32| add_sink && options & bit != 0;
        let device_id = if add_sink { Some(reader.u8()?) } else { None };
        let frame_counter = if present(Self::FRAME_COUNTER_PRESENT) { Some(reader.u32()?) } else { None };
        let key = if present(Self::KEY_PRESENT) { Some(reader.array::<16>()?) } else { None };
        let assigned_alias = if present(Self::ALIAS_PRESENT) { Some(reader.u16()?) } else { None };
        let groupcast_radius = if present(Self::RADIUS_PRESENT) { Some(reader.u8()?) } else { None };
        reader.finish()?;
        Ok(Self {
            add_sink,
            assigned_alias,
            communication_mode,
            device_id,
            frame_counter,
            gpd_fixed: options & Self::GPD_FIXED != 0,
            gpd_id,
            groupcast_radius,
            key,
            key_type: KeyType::from_bits((options >> Self::KEY_TYPE_SHIFT).truncate())?,
            mac_seq_cap: options & Self::MAC_SEQ_CAP != 0,
            remove_gpd,
            security_level: SecurityLevel::from_bits((options >> Self::SECURITY_LEVEL_SHIFT).truncate()),
            sink,
        })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small and
    /// [`Error::Unsupported`] when the sink addressing does not fit the
    /// command, the `DeviceID` does not match `AddSink`, or a pairing without
    /// `AddSink` carries the fields only an added sink has.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let sink_fits = match self.sink {
            PairingSink::Group(_) => !self.remove_gpd && !self.communication_mode.is_unicast(),
            PairingSink::None => self.remove_gpd,
            PairingSink::Unicast { ieee: _, nwk: _ } => !self.remove_gpd && self.communication_mode.is_unicast(),
        };
        let added_fields = self.frame_counter.is_some()
            || self.key.is_some()
            || self.assigned_alias.is_some()
            || self.groupcast_radius.is_some();
        if !sink_fits || self.add_sink != self.device_id.is_some() || (!self.add_sink && added_fields) {
            return Err(Error::Unsupported);
        }
        let mut writer = Writer::new(out);
        writer.u24(self.options())?;
        writer.gpd_id(&self.gpd_id)?;
        match self.sink {
            PairingSink::Group(group) => writer.u16(group)?,
            PairingSink::None => {},
            PairingSink::Unicast { ieee, nwk } => {
                writer.bytes(&ieee)?;
                writer.u16(nwk)?;
            },
        }
        if let Some(device_id) = self.device_id {
            writer.u8(device_id)?;
        }
        if let Some(frame_counter) = self.frame_counter {
            writer.u32(frame_counter)?;
        }
        if let Some(key) = self.key {
            writer.bytes(&key)?;
        }
        if let Some(alias) = self.assigned_alias {
            writer.u16(alias)?;
        }
        if let Some(radius) = self.groupcast_radius {
            writer.u8(radius)?;
        }
        Ok(writer.len())
    }

    /// Encode the 24-bit options field.
    #[inline]
    #[must_use = "the options field is only built"]
    pub fn options(&self) -> u32 {
        u32::from(u8::from(self.gpd_id.application_id()))
            | flag(self.add_sink, Self::ADD_SINK)
            | flag(self.remove_gpd, Self::REMOVE_GPD)
            | (u32::from(u8::from(self.communication_mode)) << Self::COMMUNICATION_MODE_SHIFT)
            | flag(self.gpd_fixed, Self::GPD_FIXED)
            | flag(self.mac_seq_cap, Self::MAC_SEQ_CAP)
            | (u32::from(u8::from(self.security_level)) << Self::SECURITY_LEVEL_SHIFT)
            | (u32::from(u8::from(self.key_type)) << Self::KEY_TYPE_SHIFT)
            | flag(self.frame_counter.is_some(), Self::FRAME_COUNTER_PRESENT)
            | flag(self.key.is_some(), Self::KEY_PRESENT)
            | flag(self.assigned_alias.is_some(), Self::ALIAS_PRESENT)
            | flag(self.groupcast_radius.is_some(), Self::RADIUS_PRESENT)
    }
}

/// GP Proxy Commissioning Mode (server → client 0x02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "kufuchs1/pmg24_rust and the golden-vector tests build it with struct literals"
)]
pub struct ProxyCommissioningMode {
    /// Channel (low nibble = channel − 11).
    pub channel:   Option<u8>,
    /// Enter (true) or exit (false) commissioning mode.
    pub enter:     bool,
    /// Exit mode bits ([`exit_mode`]).
    pub exit_mode: u8,
    /// Unicast communication requested.
    pub unicast:   bool,
    /// Commissioning window in seconds.
    pub window_s:  Option<u16>,
}

impl ProxyCommissioningMode {
    /// Options: channel present.
    const CHANNEL_PRESENT: u8 = 0x10;
    /// Options: enter commissioning mode.
    const ENTER: u8 = 0x01;
    /// Options: the exit mode sub-field, unshifted.
    const EXIT_MODE_MASK: u8 = 0x03;
    /// Options: shift of the exit mode sub-field (bits 2-3).
    const EXIT_MODE_SHIFT: u32 = 2;
    /// Options: unicast communication.
    const UNICAST: u8 = 0x20;
    /// Options: commissioning window present.
    const WINDOW_PRESENT: u8 = 0x02;

    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short and
    /// [`Error::TrailingBytes`] when bytes follow the last field.
    #[inline]
    pub const fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u8()?;
        let window_s = if options & Self::WINDOW_PRESENT != 0 { Some(reader.u16()?) } else { None };
        let channel = if options & Self::CHANNEL_PRESENT != 0 { Some(reader.u8()?) } else { None };
        reader.finish()?;
        Ok(Self {
            channel,
            enter: options & Self::ENTER != 0,
            exit_mode: (options >> Self::EXIT_MODE_SHIFT) & Self::EXIT_MODE_MASK,
            unicast: options & Self::UNICAST != 0,
            window_s,
        })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.u8(flag(self.enter, Self::ENTER)
            | flag(self.window_s.is_some(), Self::WINDOW_PRESENT)
            | ((self.exit_mode & Self::EXIT_MODE_MASK) << Self::EXIT_MODE_SHIFT)
            | flag(self.channel.is_some(), Self::CHANNEL_PRESENT)
            | flag(self.unicast, Self::UNICAST))?;
        if let Some(window) = self.window_s {
            writer.u16(window)?;
        }
        if let Some(channel) = self.channel {
            writer.u8(channel)?;
        }
        Ok(writer.len())
    }
}

/// GP Response (server → client 0x06).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime and the golden-vector tests build it with struct literals"
)]
pub struct Response<'payload> {
    /// GPD `CommandID` to send.
    pub command_id:                 u8,
    /// GPD identity.
    pub gpd_id:                     GpdId,
    /// GPD command payload.
    pub payload:                    &'payload [u8],
    /// Appointed `TempMaster` short address.
    pub temp_master_short:          u16,
    /// `TempMaster` Tx channel (low nibble = channel − 11).
    pub temp_master_tx_channel:     u8,
    /// Transmit on endpoint match (IEEE GPDs).
    pub transmit_on_endpoint_match: bool,
}

impl<'payload> Response<'payload> {
    /// Options: transmit on endpoint match.
    const TRANSMIT_ON_ENDPOINT_MATCH: u8 = 0x08;

    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for an
    /// unsupported `ApplicationID`.
    #[inline]
    pub const fn decode(buf: &'payload [u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u8()?;
        let app = ApplicationId::from_bits(options)?;
        let temp_master_short = reader.u16()?;
        let temp_master_tx_channel = reader.u8()?;
        let gpd_id = reader.gpd_id(app)?;
        let command_id = reader.u8()?;
        let payload = read_payload(&mut reader)?.unwrap_or(&[]);
        reader.finish()?;
        Ok(Self {
            command_id,
            gpd_id,
            payload,
            temp_master_short,
            temp_master_tx_channel,
            transmit_on_endpoint_match: options & Self::TRANSMIT_ON_ENDPOINT_MATCH != 0,
        })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` or the payload length field is too
    /// small.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.u8(u8::from(self.gpd_id.application_id())
            | flag(self.transmit_on_endpoint_match, Self::TRANSMIT_ON_ENDPOINT_MATCH))?;
        writer.u16(self.temp_master_short)?;
        writer.u8(self.temp_master_tx_channel)?;
        writer.gpd_id(&self.gpd_id)?;
        writer.u8(self.command_id)?;
        write_payload(&mut writer, Some(self.payload))?;
        Ok(writer.len())
    }

    /// IEEE 802.15.4 channel the `TempMaster` transmits on.
    #[inline]
    #[must_use = "the channel is only read"]
    pub const fn tx_channel(&self) -> u8 { (self.temp_master_tx_channel & 0x0F).saturating_add(11) }
}

/// GP Notification Response (server → client 0x00).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NotificationResponse {
    /// `FirstToForward`.
    pub first_to_forward: bool,
    /// Security frame counter being acknowledged.
    pub frame_counter:    u32,
    /// GPD identity.
    pub gpd_id:           GpdId,
    /// `NoPairing`.
    pub no_pairing:       bool,
}

impl NotificationResponse {
    /// Options: `FirstToForward`.
    const FIRST_TO_FORWARD: u8 = 0x08;
    /// Options: `NoPairing`.
    const NO_PAIRING: u8 = 0x10;

    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for an
    /// unsupported `ApplicationID`.
    #[inline]
    pub const fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u8()?;
        let gpd_id = reader.gpd_id(ApplicationId::from_bits(options)?)?;
        let frame_counter = reader.u32()?;
        reader.finish()?;
        Ok(Self {
            first_to_forward: options & Self::FIRST_TO_FORWARD != 0,
            frame_counter,
            gpd_id,
            no_pairing: options & Self::NO_PAIRING != 0,
        })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.u8(u8::from(self.gpd_id.application_id())
            | flag(self.first_to_forward, Self::FIRST_TO_FORWARD)
            | flag(self.no_pairing, Self::NO_PAIRING))?;
        writer.gpd_id(&self.gpd_id)?;
        writer.u32(self.frame_counter)?;
        Ok(writer.len())
    }
}

/// GP Tunneling Stop (client → server 0x03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TunnelingStop {
    /// Last GPD security frame counter.
    pub frame_counter:     u32,
    /// GPD identity.
    pub gpd_id:            GpdId,
    /// Proxy distance.
    pub gpp_distance:      i8,
    /// Proxy IEEE short address.
    pub gpp_short_address: u16,
    /// Options byte; the low three bits select the GPD `ApplicationID`.
    pub options:           u8,
}

impl TunnelingStop {
    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for an
    /// unsupported `ApplicationID`.
    #[inline]
    pub const fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u8()?;
        let gpd_id = reader.gpd_id(ApplicationId::from_bits(options)?)?;
        let frame_counter = reader.u32()?;
        let gpp_short_address = reader.u16()?;
        let gpp_distance = reader.u8()?.cast_signed();
        reader.finish()?;
        Ok(Self { frame_counter, gpd_id, gpp_distance, gpp_short_address, options })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small and
    /// [`Error::Unsupported`] when the options do not carry the GPD's
    /// `ApplicationID`.
    #[inline]
    pub const fn encode(&self, out: &mut [u8]) -> Result<usize> {
        if self.options & APPLICATION_ID_MASK != u8::from(self.gpd_id.application_id()) {
            return Err(Error::Unsupported);
        }
        let mut writer = Writer::new(out);
        writer.u8(self.options)?;
        writer.gpd_id(&self.gpd_id)?;
        writer.u32(self.frame_counter)?;
        writer.u16(self.gpp_short_address)?;
        writer.u8(self.gpp_distance.cast_unsigned())?;
        Ok(writer.len())
    }
}

/// GP Pairing Search (client → server 0x01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_structs, reason = "zigbee-runtime builds it with struct literals")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per option bit of the command; zigbee-runtime sets them by name"
)]
pub struct PairingSearch {
    /// GPD identity.
    pub gpd_id: GpdId,
    /// Request commissioned groupcast sinks.
    pub request_commissioned_groupcast: bool,
    /// Request derived groupcast sinks.
    pub request_derived_groupcast: bool,
    /// Request the frame counter.
    pub request_frame_counter: bool,
    /// Request the security key.
    pub request_key: bool,
    /// Request unicast sinks.
    pub request_unicast: bool,
}

impl PairingSearch {
    /// Options: request commissioned groupcast sinks.
    const COMMISSIONED_GROUPCAST: u16 = 1 << 5_u32;
    /// Options: request derived groupcast sinks.
    const DERIVED_GROUPCAST: u16 = 1 << 4_u32;
    /// Options: request the frame counter.
    const FRAME_COUNTER: u16 = 1 << 6_u32;
    /// Options: request the security key.
    const KEY: u16 = 1 << 7_u32;
    /// Options: request unicast sinks.
    const UNICAST: u16 = 1 << 3_u32;

    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for an
    /// unsupported `ApplicationID`.
    #[inline]
    pub const fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u16()?;
        let gpd_id = reader.gpd_id(ApplicationId::from_bits(options.truncate())?)?;
        reader.finish()?;
        Ok(Self {
            gpd_id,
            request_commissioned_groupcast: options & Self::COMMISSIONED_GROUPCAST != 0,
            request_derived_groupcast: options & Self::DERIVED_GROUPCAST != 0,
            request_frame_counter: options & Self::FRAME_COUNTER != 0,
            request_key: options & Self::KEY != 0,
            request_unicast: options & Self::UNICAST != 0,
        })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.u16(
            u16::from(u8::from(self.gpd_id.application_id()))
                | flag(self.request_unicast, Self::UNICAST)
                | flag(self.request_derived_groupcast, Self::DERIVED_GROUPCAST)
                | flag(self.request_commissioned_groupcast, Self::COMMISSIONED_GROUPCAST)
                | flag(self.request_frame_counter, Self::FRAME_COUNTER)
                | flag(self.request_key, Self::KEY),
        )?;
        writer.gpd_id(&self.gpd_id)?;
        Ok(writer.len())
    }
}

/// GP Proxy Table Request (server → client 0x0B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyTableRequest {
    /// Request the entry for a GPD.
    ByGpdId(GpdId),
    /// Request entries starting at an index.
    ByIndex(u8),
}

impl ProxyTableRequest {
    /// Options: request type "by index" (bits 3-4 = 0b01).
    const BY_INDEX: u8 = 1 << 3_u32;
    /// Options: the request type sub-field.
    const REQUEST_TYPE_MASK: u8 = 0x18;

    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for a
    /// reserved request type or an unsupported `ApplicationID`.
    #[inline]
    pub const fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u8()?;
        let request = match options & Self::REQUEST_TYPE_MASK {
            0 => Self::ByGpdId(reader.gpd_id(ApplicationId::from_bits(options)?)?),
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
    pub const fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        match *self {
            Self::ByGpdId(id) => {
                writer.u8(u8::from(id.application_id()))?;
                writer.gpd_id(&id)?;
            },
            Self::ByIndex(index) => {
                writer.u8(Self::BY_INDEX)?;
                writer.u8(index)?;
            },
        }
        Ok(writer.len())
    }
}

/// Decode a GPD command payload with its length byte; `None` when the length
/// is the unspecified 0xFF.
const fn read_payload<'payload>(reader: &mut Reader<'payload>) -> Result<Option<&'payload [u8]>> {
    let len = reader.u8()?;
    if len == UNSPECIFIED_PAYLOAD {
        return Ok(None);
    }
    Ok(Some(reader.bytes(usize::from(len))?))
}

/// Encode a GPD command payload with its length byte; `None` is the
/// unspecified length 0xFF.
const fn write_payload(writer: &mut Writer<'_>, payload: Option<&[u8]>) -> Result<()> {
    let Some(data) = payload else { return writer.u8(UNSPECIFIED_PAYLOAD) };
    let len = u8::try_from(data.len()).ok().filter(const |&len| len != UNSPECIFIED_PAYLOAD).ok_or(Error::BufferFull)?;
    writer.u8(len)?;
    writer.bytes(data)
}

#[cfg(test)]
mod tests {
    use super::{Error, GpdId, GppGpdLink, KeyType, Notification, ProxyInfo, SecurityLevel, TunnelingStop};

    #[test]
    fn link_byte_matches_zigpy_formula() {
        let strong = GppGpdLink::from_rssi_lqi(-60, 200);
        assert_eq!(strong.rssi_dbm(), -60);
        assert_eq!(strong.link_quality(), 3);
        let weak = GppGpdLink::from_rssi_lqi(-120, 10);
        assert_eq!(weak.rssi_dbm(), -110);
        assert_eq!(weak.link_quality(), 0);
    }

    #[test]
    fn rssi_link_quality_bands() {
        for (rssi, quality, byte) in [
            (20, 3, 0xC0 | 0x3B),
            (-50, 3, 0xC0 | 0x1E),
            (-70, 3, 0xC0 | 0x14),
            (-71, 2, 0x80 | 0x13),
            (-82, 2, 0x80 | 0x0E),
            (-85, 2, 0x80 | 0x0C),
            (-86, 1, 0x40 | 0x0C),
            (-95, 1, 0x40 | 0x07),
            (-96, 0, 0x07),
            (-120, 0, 0x00),
        ] {
            let link = GppGpdLink::from_rssi(rssi);
            assert_eq!(link.link_quality(), quality, "{rssi} dBm");
            assert_eq!(link.0, byte, "{rssi} dBm");
        }
    }

    #[test]
    fn notification_round_trip_and_strictness() {
        let notification = Notification {
            also_commissioned_group: true,
            also_derived_group:      false,
            also_unicast:            false,
            bidirectional_cap:       false,
            command_id:              0x20,
            frame_counter:           7,
            gpd_id:                  GpdId::SrcId(0x0102_0304),
            key_type:                KeyType::IndividualKey,
            payload:                 Some(&[]),
            proxy_info:              ProxyInfo::Link { gpp_short: 0x5C06, link: GppGpdLink(0xC0 | 0x14) },
            rx_after_tx:             false,
            security_level:          SecurityLevel::Encrypted,
            tx_queue_full:           false,
        };
        let mut buf = [0_u8; 32];
        let len = assert_ok!(notification.encode(&mut buf));
        assert_eq!(Notification::decode(assert_some!(buf.get(..len))), Ok(notification));
        assert_eq!(Notification::decode(assert_some!(buf.get(..=len))), Err(Error::TrailingBytes));
    }

    #[test]
    fn tunneling_stop_round_trips_srcid_and_ieee_payloads() {
        for (stop, wire) in [
            (
                TunnelingStop {
                    frame_counter:     0x1122_3344,
                    gpd_id:            GpdId::SrcId(0x0102_0304),
                    gpp_distance:      -7,
                    gpp_short_address: 0x5566,
                    options:           0,
                },
                Some(&[0x00, 0x04, 0x03, 0x02, 0x01, 0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0xF9][..]),
            ),
            (
                TunnelingStop {
                    frame_counter:     0x1122_3344,
                    gpd_id:            GpdId::Ieee { endpoint: 9, ieee: [1, 2, 3, 4, 5, 6, 7, 8] },
                    gpp_distance:      -7,
                    gpp_short_address: 0x5566,
                    options:           2,
                },
                None,
            ),
        ] {
            let mut buf = [0_u8; 32];
            let len = assert_ok!(stop.encode(&mut buf));
            if let Some(expected) = wire {
                assert_eq!(buf.get(..len), Some(expected));
            }
            assert_eq!(TunnelingStop::decode(assert_some!(buf.get(..len))), Ok(stop));
            assert_eq!(TunnelingStop::decode(assert_some!(buf.get(..=len))), Err(Error::TrailingBytes));
        }
    }
}
