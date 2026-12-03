//! GP sink configuration commands of the Green Power cluster.
//!
//! GP Pairing Configuration (client → server 0x09), GP Translation Table
//! Update (0x07) and Request (0x08), GP Translation Table Response (server →
//! client 0x08), and decoders for the GP Sink Table Response (server → client
//! 0x0A) and GP Proxy Table Response (client → server 0x0B) a commissioning
//! tool receives.
//!
//! A commissioning tool (a hub, a ZRHP network co-processor) encodes the
//! requests and decodes the responses; a sink with the translation table
//! ([`crate::sink`], feature `translation-table`) decodes the requests and
//! encodes the response.
//!
//! No GP specification text is available to this project. The field order,
//! presence conditions and value semantics follow the certified Silicon Labs
//! GP 1.1 implementation: `gecko_sdk` 4.5 `app/zcl/green-power.xml`
//! (`GpPairingConfiguration`, `GpTranslationTableUpdate`,
//! `GpTranslationTableResponse`), the generated parser
//! `zcl_decode_green_power_cluster_gp_pairing_configuration_command`, and
//! `green-power-translation-table.c` (`copyTranslationTableEntryToBuffer`,
//! `emberAfGreenPowerClusterGpTranslationTableUpdateCallback`).

pub mod app_info;
pub mod paired_endpoints;
pub mod pairing_action;
pub mod tt_action;

use crate::{
    Error,
    Result,
    codec::{Reader, Writer, flag},
    proxy::ProxyEntry,
    sink::SinkEntry,
    types::{ApplicationId, CommunicationMode, GpdId, KeyType, SecurityLevel},
};
use zigbee_crypto::AesKey;

/// Translations in one GP Translation Table Update (3-bit count).
pub const MAX_TRANSLATIONS_PER_UPDATE: usize = 7;
/// Translation endpoint that hands the GPD command to the application
/// untranslated (`gecko_sdk`
/// `EMBER_AF_GP_TRANSLATION_TABLE_ZB_ENDPOINT_PASS_FRAME_TO_APLLICATION`).
pub const PASS_TO_APPLICATION: u8 = 0xFC;
/// `ZigbeePayloadLength` of a payload copied from the GPD command (`gecko_sdk`
/// `GREEN_POWER_SERVER_GPD_COMMAND_PAYLOAD_UNSPECIFIED_LENGTH`).
pub const PAYLOAD_COPY_GPD: u8 = 0xFF;
/// `ZigbeePayloadLength` of a payload derived from the GPD command
/// (`gecko_sdk` `GREEN_POWER_SERVER_GPD_COMMAND_PAYLOAD_TT_DERIVED_LENGTH`).
pub const PAYLOAD_DERIVED: u8 = 0xFE;

/// Most server or client clusters in a cluster list (4-bit counts).
const MAX_CLUSTERS: u8 = 0x0F;

/// Security of a GP Pairing Configuration (`SecurityUse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_structs, reason = "zigbee-runtime builds it with struct literals")]
pub struct PairingSecurity {
    /// GPD key.
    pub key:      AesKey,
    /// Key type.
    pub key_type: KeyType,
    /// Security level (the reserved level is rejected by the sink).
    pub level:    SecurityLevel,
}

impl PairingSecurity {
    /// Shift of the key type sub-field of the security options (bits 2-4).
    const KEY_TYPE_SHIFT: u32 = 2;

    /// The security options byte.
    fn options(self) -> u8 { u8::from(self.level) | (u8::from(self.key_type) << Self::KEY_TYPE_SHIFT) }

    /// Decode the key that follows the frame counter; `options` is the
    /// security options byte read before the counter.
    fn read(reader: &mut Reader<'_>, options: u8) -> Result<Self> {
        let key_type = KeyType::from_bits(options >> Self::KEY_TYPE_SHIFT)?;
        Ok(Self { key: reader.array::<16>()?, key_type, level: SecurityLevel::from_bits(options) })
    }
}

/// GP Pairing Configuration application information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ApplicationInformation<'cfg> {
    /// Total number of reports, number of reports and the report
    /// descriptors ([`app_info::APPLICATION_DESCRIPTION`]); the descriptors
    /// run to the end of the frame.
    pub application_description: Option<(u8, u8, &'cfg [u8])>,
    /// [`app_info`] bits.
    pub bits:                    u8,
    /// Client cluster IDs, little-endian `u16` each.
    pub client_clusters:         &'cfg [u8],
    /// GPD command list ([`app_info::GPD_COMMANDS`]).
    pub gpd_commands:            &'cfg [u8],
    /// Manufacturer ID ([`app_info::MANUFACTURER_ID`]).
    pub manufacturer_id:         Option<u16>,
    /// Model ID ([`app_info::MODEL_ID`]).
    pub model_id:                Option<u16>,
    /// Server cluster IDs, little-endian `u16` each
    /// ([`app_info::CLUSTER_LIST`]).
    pub server_clusters:         &'cfg [u8],
    /// Switch information after its length byte
    /// ([`app_info::SWITCH_INFORMATION`]): configuration, current contacts.
    pub switch_information:      &'cfg [u8],
}

impl<'cfg> ApplicationInformation<'cfg> {
    /// Decode the application information field and the fields it
    /// announces.
    fn read(reader: &mut Reader<'cfg>) -> Result<Self> {
        let bits = reader.u8()?;
        let mut info = Self { bits, ..Self::default() };
        if bits & app_info::MANUFACTURER_ID != 0 {
            info.manufacturer_id = Some(reader.u16()?);
        }
        if bits & app_info::MODEL_ID != 0 {
            info.model_id = Some(reader.u16()?);
        }
        if bits & app_info::GPD_COMMANDS != 0 {
            let len = usize::from(reader.u8()?);
            info.gpd_commands = reader.bytes(len)?;
        }
        if bits & app_info::CLUSTER_LIST != 0 {
            let counts = reader.u8()?;
            info.server_clusters = reader.bytes(usize::from(counts & MAX_CLUSTERS).saturating_mul(2))?;
            info.client_clusters = reader.bytes(usize::from(counts >> 4_u32).saturating_mul(2))?;
        }
        if bits & app_info::SWITCH_INFORMATION != 0 {
            let len = usize::from(reader.u8()?);
            info.switch_information = reader.bytes(len)?;
        }
        if bits & app_info::APPLICATION_DESCRIPTION != 0 {
            let total = reader.u8()?;
            let count = reader.u8()?;
            info.application_description = Some((total, count, reader.rest()));
        }
        Ok(info)
    }

    /// Encode the application information field and the fields it
    /// announces, [`Error::Unsupported`] when the bits do not match the
    /// fields or a list does not fit its count.
    fn write(&self, writer: &mut Writer<'_>) -> Result<()> {
        let present = |bit: u8, has: bool| (self.bits & bit != 0) == has;
        let absent = |bit: u8, empty: bool| self.bits & bit != 0 || empty;
        let server_count = cluster_count(self.server_clusters)?;
        let client_count = cluster_count(self.client_clusters)?;
        let commands_len = u8::try_from(self.gpd_commands.len()).ok().ok_or(Error::Unsupported)?;
        let switch_len = u8::try_from(self.switch_information.len()).ok().ok_or(Error::Unsupported)?;
        if !present(app_info::MANUFACTURER_ID, self.manufacturer_id.is_some())
            || !present(app_info::MODEL_ID, self.model_id.is_some())
            || !present(app_info::APPLICATION_DESCRIPTION, self.application_description.is_some())
            || !absent(app_info::GPD_COMMANDS, self.gpd_commands.is_empty())
            || !absent(app_info::CLUSTER_LIST, self.server_clusters.is_empty() && self.client_clusters.is_empty())
            || !absent(app_info::SWITCH_INFORMATION, self.switch_information.is_empty())
        {
            return Err(Error::Unsupported);
        }
        writer.u8(self.bits)?;
        if let Some(manufacturer) = self.manufacturer_id {
            writer.u16(manufacturer)?;
        }
        if let Some(model) = self.model_id {
            writer.u16(model)?;
        }
        if self.bits & app_info::GPD_COMMANDS != 0 {
            writer.u8(commands_len)?;
            writer.bytes(self.gpd_commands)?;
        }
        if self.bits & app_info::CLUSTER_LIST != 0 {
            writer.u8(server_count | (client_count << 4_u32))?;
            writer.bytes(self.server_clusters)?;
            writer.bytes(self.client_clusters)?;
        }
        if self.bits & app_info::SWITCH_INFORMATION != 0 {
            writer.u8(switch_len)?;
            writer.bytes(self.switch_information)?;
        }
        if let Some((total, count, descriptors)) = self.application_description {
            writer.u8(total)?;
            writer.u8(count)?;
            writer.bytes(descriptors)?;
        }
        Ok(())
    }
}

/// GP Pairing Configuration (client → server 0x09).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_structs, reason = "zigbee-runtime builds it with struct literals")]
pub struct PairingConfiguration<'cfg> {
    /// `Actions` ([`pairing_action`]).
    pub actions:                    u8,
    /// Application information.
    pub application_information:    Option<ApplicationInformation<'cfg>>,
    /// Assigned alias.
    pub assigned_alias:             Option<u16>,
    /// Communication mode.
    pub communication_mode:         CommunicationMode,
    /// GPD `DeviceID`.
    pub device_id:                  u8,
    /// GPD fixed location.
    pub fixed_location:             bool,
    /// GPD security frame counter (present with security or the sequence
    /// number capability).
    pub frame_counter:              Option<u32>,
    /// GPD identity.
    pub gpd_id:                     GpdId,
    /// Groupcast radius.
    pub groupcast_radius:           u8,
    /// Group list of [`CommunicationMode::CommissionedGroupcast`]: (group,
    /// alias) pairs, 4 bytes each, little-endian.
    pub groups:                     &'cfg [u8],
    /// GPD MAC sequence number capability.
    pub mac_seq_cap:                bool,
    /// `NumberOfPairedEndpoints` ([`paired_endpoints`] or a count).
    pub number_of_paired_endpoints: u8,
    /// Paired endpoints (when the count is 1..=0xFC).
    pub paired_endpoints:           &'cfg [u8],
    /// GPD `RxOnCapability`.
    pub rx_on_cap:                  bool,
    /// `SecurityUse` fields.
    pub security:                   Option<PairingSecurity>,
}

impl<'cfg> PairingConfiguration<'cfg> {
    /// Options: application information present.
    const APP_INFO_PRESENT: u16 = 1 << 10_u32;
    /// Options: assigned alias present.
    const ASSIGNED_ALIAS: u16 = 1 << 8_u32;
    /// Options: shift of the communication mode sub-field (bits 3-4).
    const COMMUNICATION_MODE_SHIFT: u32 = 3;
    /// Options: fixed location.
    const FIXED_LOCATION: u16 = 1 << 7_u32;
    /// Options: MAC sequence number capability.
    const MAC_SEQ_CAP: u16 = 1 << 5_u32;
    /// Options: `RxOnCapability`.
    const RX_ON_CAP: u16 = 1 << 6_u32;
    /// Options: `SecurityUse` present.
    const SECURITY_USE: u16 = 1 << 9_u32;

    /// The action sub-field.
    #[inline]
    #[must_use = "the action is only read"]
    pub const fn action(&self) -> u8 { self.actions & pairing_action::ACTION_MASK }

    /// Decode. Every field up to the application information is checked
    /// strictly; trailing bytes are an error except after an application
    /// description, whose report descriptors run to the end.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for an
    /// unsupported `ApplicationID` or key type.
    #[inline]
    pub fn decode(buf: &'cfg [u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let actions = reader.u8()?;
        let options = reader.u16()?;
        let gpd_id = reader.gpd_id(ApplicationId::from_bits(options.truncate())?)?;
        let communication_mode = CommunicationMode::from_bits((options >> Self::COMMUNICATION_MODE_SHIFT).truncate());
        let device_id = reader.u8()?;
        let groups = if communication_mode == CommunicationMode::CommissionedGroupcast {
            let count = usize::from(reader.u8()?);
            reader.bytes(count.saturating_mul(4))?
        } else {
            &[]
        };
        let assigned_alias = if options & Self::ASSIGNED_ALIAS != 0 { Some(reader.u16()?) } else { None };
        let groupcast_radius = reader.u8()?;
        let security_options = if options & Self::SECURITY_USE != 0 { Some(reader.u8()?) } else { None };
        let mac_seq_cap = options & Self::MAC_SEQ_CAP != 0;
        let frame_counter = if security_options.is_some() || mac_seq_cap { Some(reader.u32()?) } else { None };
        let security = security_options.map(|security| PairingSecurity::read(&mut reader, security)).transpose()?;
        let number_of_paired_endpoints = reader.u8()?;
        let paired_endpoints = if counts_endpoints(number_of_paired_endpoints) {
            reader.bytes(usize::from(number_of_paired_endpoints))?
        } else {
            &[]
        };
        let application_information =
            if options & Self::APP_INFO_PRESENT != 0 { Some(ApplicationInformation::read(&mut reader)?) } else { None };
        reader.finish()?;
        Ok(Self {
            actions,
            application_information,
            assigned_alias,
            communication_mode,
            device_id,
            fixed_location: options & Self::FIXED_LOCATION != 0,
            frame_counter,
            gpd_id,
            groupcast_radius,
            groups,
            mac_seq_cap,
            number_of_paired_endpoints,
            paired_endpoints,
            rx_on_cap: options & Self::RX_ON_CAP != 0,
            security,
        })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small and
    /// [`Error::Unsupported`] when the group list, the frame counter, the
    /// paired endpoints or the application information do not match the
    /// fields that announce them.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let groupcast = self.communication_mode == CommunicationMode::CommissionedGroupcast;
        let counted = counts_endpoints(self.number_of_paired_endpoints);
        let (group_list, group_rest) = self.groups.as_chunks::<4>();
        let group_count = u8::try_from(group_list.len()).ok().ok_or(Error::Unsupported)?;
        if !group_rest.is_empty()
            || (!groupcast && !self.groups.is_empty())
            || self.frame_counter.is_some() != (self.security.is_some() || self.mac_seq_cap)
            || (counted && self.paired_endpoints.len() != usize::from(self.number_of_paired_endpoints))
            || (!counted && !self.paired_endpoints.is_empty())
        {
            return Err(Error::Unsupported);
        }
        let mut writer = Writer::new(out);
        writer.u8(self.actions)?;
        writer.u16(self.options())?;
        writer.gpd_id(&self.gpd_id)?;
        writer.u8(self.device_id)?;
        if groupcast {
            writer.u8(group_count)?;
            writer.bytes(self.groups)?;
        }
        if let Some(alias) = self.assigned_alias {
            writer.u16(alias)?;
        }
        writer.u8(self.groupcast_radius)?;
        if let Some(security) = self.security {
            writer.u8(security.options())?;
        }
        if let Some(frame_counter) = self.frame_counter {
            writer.u32(frame_counter)?;
        }
        if let Some(security) = self.security {
            writer.bytes(&security.key)?;
        }
        writer.u8(self.number_of_paired_endpoints)?;
        writer.bytes(self.paired_endpoints)?;
        if let Some(info) = self.application_information.as_ref() {
            info.write(&mut writer)?;
        }
        Ok(writer.len())
    }

    /// The commissioned (group, alias) pairs; alias `0xFFFF` means derived.
    #[inline]
    pub fn group_list(&self) -> impl Iterator<Item = (u16, u16)> + 'cfg {
        self.groups.as_chunks::<4>().0.iter().map(|&[group_low, group_high, alias_low, alias_high]| {
            (u16::from_le_bytes([group_low, group_high]), u16::from_le_bytes([alias_low, alias_high]))
        })
    }

    /// The 16-bit options field.
    #[inline]
    #[must_use = "the options field is only built"]
    pub fn options(&self) -> u16 {
        u16::from(u8::from(self.gpd_id.application_id()))
            | (u16::from(u8::from(self.communication_mode)) << Self::COMMUNICATION_MODE_SHIFT)
            | flag(self.mac_seq_cap, Self::MAC_SEQ_CAP)
            | flag(self.rx_on_cap, Self::RX_ON_CAP)
            | flag(self.fixed_location, Self::FIXED_LOCATION)
            | flag(self.assigned_alias.is_some(), Self::ASSIGNED_ALIAS)
            | flag(self.security.is_some(), Self::SECURITY_USE)
            | flag(self.application_information.is_some(), Self::APP_INFO_PRESENT)
    }

    /// Whether the sink must send GP Pairing.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn send_gp_pairing(&self) -> bool { self.actions & pairing_action::SEND_GP_PAIRING != 0 }
}

/// The Zigbee payload of a translation (`ZigbeePayloadLength` semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TtPayload<'cfg> {
    /// The GPD command payload, copied ([`PAYLOAD_COPY_GPD`]).
    CopyGpd,
    /// Derived from the GPD command payload as in the sink's default
    /// translation ([`PAYLOAD_DERIVED`]).
    Derived,
    /// A fixed payload (length 0..=0xFD; empty: no payload).
    Fixed(&'cfg [u8]),
}

/// One translation of a GP Translation Table Update or Response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_structs, reason = "zigbee-runtime builds it with struct literals")]
pub struct TranslationRecord<'cfg> {
    /// Additional information block contents (after its length byte).
    pub additional_info: Option<&'cfg [u8]>,
    /// Zigbee cluster.
    pub cluster:         u16,
    /// Target endpoint on the sink ([`PASS_TO_APPLICATION`]: untranslated).
    pub endpoint:        u8,
    /// GPD `CommandID`.
    pub gpd_command:     u8,
    /// Translation Table index (Update only; GP 1.1 sends 0xFF and the sink
    /// ignores it).
    pub index:           u8,
    /// Zigbee payload.
    pub payload:         TtPayload<'cfg>,
    /// Zigbee profile.
    pub profile:         u16,
    /// Zigbee (ZCL cluster-specific) command.
    pub zcl_command:     u8,
}

impl<'cfg> TranslationRecord<'cfg> {
    /// The (GPD command, endpoint, profile, cluster) part of the quintuple
    /// that identifies translations for Replace and Remove.
    #[inline]
    #[must_use = "the key is only read"]
    pub const fn key(&self) -> (u8, u8, u16, u16) { (self.gpd_command, self.endpoint, self.profile, self.cluster) }

    /// Decode a record; `with_index`: the Update layout with the index
    /// byte, `with_additional`: an additional information block follows.
    fn read(reader: &mut Reader<'cfg>, with_index: bool, with_additional: bool) -> Result<Self> {
        let index = if with_index { reader.u8()? } else { 0xFF };
        let gpd_command = reader.u8()?;
        let endpoint = reader.u8()?;
        let profile = reader.u16()?;
        let cluster = reader.u16()?;
        let zcl_command = reader.u8()?;
        let payload = match reader.u8()? {
            PAYLOAD_DERIVED => TtPayload::Derived,
            PAYLOAD_COPY_GPD => TtPayload::CopyGpd,
            len => TtPayload::Fixed(reader.bytes(usize::from(len))?),
        };
        let additional_info = if with_additional {
            let len = usize::from(reader.u8()?);
            Some(reader.bytes(len)?)
        } else {
            None
        };
        Ok(Self { additional_info, cluster, endpoint, gpd_command, index, payload, profile, zcl_command })
    }

    /// Write the record (`with_index`: the Update layout with the index
    /// byte).
    fn write(&self, writer: &mut Writer<'_>, with_index: bool) -> Result<()> {
        if with_index {
            writer.u8(self.index)?;
        }
        writer.u8(self.gpd_command)?;
        writer.u8(self.endpoint)?;
        writer.u16(self.profile)?;
        writer.u16(self.cluster)?;
        writer.u8(self.zcl_command)?;
        match self.payload {
            TtPayload::CopyGpd => writer.u8(PAYLOAD_COPY_GPD)?,
            TtPayload::Derived => writer.u8(PAYLOAD_DERIVED)?,
            TtPayload::Fixed(payload) => {
                let len =
                    u8::try_from(payload.len()).ok().filter(|&len| len < PAYLOAD_DERIVED).ok_or(Error::BufferFull)?;
                writer.u8(len)?;
                writer.bytes(payload)?;
            },
        }
        if let Some(info) = self.additional_info {
            writer.u8(u8::try_from(info.len()).ok().ok_or(Error::BufferFull)?)?;
            writer.bytes(info)?;
        }
        Ok(())
    }
}

/// GP Translation Table Update (client → server 0x07).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::partial_pub_fields,
    reason = "only the decoder sets the validated translations; the sink's translation table and configuration \
              read the public fields"
)]
pub struct TranslationTableUpdate<'cfg> {
    /// [`tt_action`].
    pub action:          u8,
    /// The translations carry an additional information block.
    pub additional_info: bool,
    /// Number of translations in `translations`.
    count:               u8,
    /// GPD identity.
    pub gpd_id:          GpdId,
    /// The translations, validated by [`decode`](Self::decode).
    translations:        &'cfg [u8],
}

impl<'cfg> TranslationTableUpdate<'cfg> {
    /// Options: the action sub-field, unshifted.
    const ACTION_MASK: u16 = 0x03;
    /// Options: shift of the action sub-field (bits 3-4).
    const ACTION_SHIFT: u32 = 3;
    /// Options: additional information block present.
    const ADDITIONAL_INFO: u16 = 1 << 8_u32;
    /// Options: the translation count sub-field, unshifted.
    const COUNT_MASK: u16 = 0x07;
    /// Options: shift of the translation count sub-field (bits 5-7).
    const COUNT_SHIFT: u32 = 5;
    /// Options: the reserved bits.
    const RESERVED: u16 = 0xFE00;

    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field or translation is cut short,
    /// [`Error::TrailingBytes`] when bytes follow the last translation and
    /// [`Error::Unsupported`] for reserved options bits or an unsupported
    /// `ApplicationID`.
    #[inline]
    pub fn decode(buf: &'cfg [u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u16()?;
        if options & Self::RESERVED != 0 {
            return Err(Error::Unsupported);
        }
        let gpd_id = reader.gpd_id(ApplicationId::from_bits(options.truncate())?)?;
        let action = ((options >> Self::ACTION_SHIFT) & Self::ACTION_MASK).truncate();
        let count = ((options >> Self::COUNT_SHIFT) & Self::COUNT_MASK).truncate();
        let additional_info = options & Self::ADDITIONAL_INFO != 0;
        let translations = reader.rest();
        let mut check = Reader::new(translations);
        for _ in 0..count {
            TranslationRecord::read(&mut check, true, additional_info)?;
        }
        check.finish()?;
        Ok(Self { action, additional_info, count, gpd_id, translations })
    }

    /// Encode an update of `records` (at most
    /// [`MAX_TRANSLATIONS_PER_UPDATE`]; all with or all without an
    /// additional information block) into `out`.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` or a length field is too small and
    /// [`Error::Unsupported`] for too many records, a reserved action or
    /// records that disagree on the additional information block.
    #[inline]
    pub fn encode(gpd_id: &GpdId, action: u8, records: &[TranslationRecord<'_>], out: &mut [u8]) -> Result<usize> {
        let additional = records.first().is_some_and(|record| record.additional_info.is_some());
        let count = u16::try_from(records.len()).ok().filter(|&count| count <= Self::COUNT_MASK);
        let Some(record_count) = count else { return Err(Error::Unsupported) };
        if action > tt_action::REMOVE || records.iter().any(|record| record.additional_info.is_some() != additional) {
            return Err(Error::Unsupported);
        }
        let mut writer = Writer::new(out);
        writer.u16(
            u16::from(u8::from(gpd_id.application_id()))
                | (u16::from(action) << Self::ACTION_SHIFT)
                | (record_count << Self::COUNT_SHIFT)
                | flag(additional, Self::ADDITIONAL_INFO),
        )?;
        writer.gpd_id(gpd_id)?;
        for record in records {
            record.write(&mut writer, true)?;
        }
        Ok(writer.len())
    }

    /// Whether the update carries no translation.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn is_empty(&self) -> bool { self.count == 0 }

    /// Number of translations.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn len(&self) -> usize { usize::from(self.count) }

    /// The translations.
    #[inline]
    pub fn translations(&self) -> impl Iterator<Item = TranslationRecord<'cfg>> + 'cfg {
        let mut reader = Reader::new(self.translations);
        let additional = self.additional_info;
        (0..self.count).map_while(move |_| TranslationRecord::read(&mut reader, true, additional).ok())
    }
}

/// GP Translation Table Request (client → server 0x08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TranslationTableRequest {
    /// First entry index.
    pub start_index: u8,
}

impl TranslationTableRequest {
    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] for an empty payload and
    /// [`Error::TrailingBytes`] when bytes follow the index.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let start_index = reader.u8()?;
        reader.finish()?;
        Ok(Self { start_index })
    }

    /// Encode into `out`.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is empty.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.u8(self.start_index)?;
        Ok(writer.len())
    }
}

/// GP Translation Table Response (server → client 0x08).
///
/// Status, options (`ApplicationID`, additional information block present),
/// total entries, start index, entry count, then the entries, each the GPD
/// ID followed by a [`TranslationRecord`] without the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::partial_pub_fields,
    reason = "only the decoder sets the validated entries; zigbee-runtime and the sink read the public fields"
)]
pub struct TranslationTableResponse<'cfg> {
    /// The entries carry an additional information block.
    pub additional_info: bool,
    /// `ApplicationID` of every entry.
    pub application_id:  ApplicationId,
    /// Number of entries in `entries`.
    count:               u8,
    /// The entries, validated by [`decode`](Self::decode).
    entries:             &'cfg [u8],
    /// Index of the first entry.
    pub start_index:     u8,
    /// ZCL status (`SUCCESS`, `NOT_FOUND`, `INSUFFICIENT_SPACE`).
    pub status:          u8,
    /// Entries in the sink's table.
    pub total:           u8,
}

impl<'cfg> TranslationTableResponse<'cfg> {
    /// Options: additional information block present.
    const ADDITIONAL_INFO: u8 = 0x08;
    /// Options: the reserved bits.
    const RESERVED: u8 = 0xF0;

    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field or entry is cut short,
    /// [`Error::TrailingBytes`] when bytes follow the last entry and
    /// [`Error::Unsupported`] for reserved options bits or an unsupported
    /// `ApplicationID`.
    #[inline]
    pub fn decode(buf: &'cfg [u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let status = reader.u8()?;
        let options = reader.u8()?;
        if options & Self::RESERVED != 0 {
            return Err(Error::Unsupported);
        }
        let application_id = ApplicationId::from_bits(options)?;
        let additional_info = options & Self::ADDITIONAL_INFO != 0;
        let total = reader.u8()?;
        let start_index = reader.u8()?;
        let count = reader.u8()?;
        let entries = reader.rest();
        let mut check = Reader::new(entries);
        for _ in 0..count {
            check.gpd_id(application_id)?;
            TranslationRecord::read(&mut check, false, additional_info)?;
        }
        check.finish()?;
        Ok(Self { additional_info, application_id, count, entries, start_index, status, total })
    }

    /// Encode one entry (GPD ID and the translation) into `out`.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` or a length field of the record is
    /// too small.
    #[inline]
    pub fn encode_entry(gpd_id: &GpdId, record: &TranslationRecord<'_>, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.gpd_id(gpd_id)?;
        record.write(&mut writer, false)?;
        Ok(writer.len())
    }

    /// Encode the fixed header; entries are appended with
    /// [`encode_entry`](Self::encode_entry) and the count patched at
    /// offset 4.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is shorter than the header.
    #[inline]
    pub fn encode_header(
        out: &mut [u8],
        status: u8,
        application_id: ApplicationId,
        total: u8,
        start_index: u8,
        count: u8,
    ) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.bytes(&[status, u8::from(application_id), total, start_index, count])?;
        Ok(writer.len())
    }

    /// The entries.
    #[inline]
    pub fn entries(&self) -> impl Iterator<Item = (GpdId, TranslationRecord<'cfg>)> + 'cfg {
        let mut reader = Reader::new(self.entries);
        let app = self.application_id;
        let additional = self.additional_info;
        (0..self.count).map_while(move |_| {
            let id = reader.gpd_id(app).ok()?;
            Some((id, TranslationRecord::read(&mut reader, false, additional).ok()?))
        })
    }

    /// Whether the response carries no entry.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn is_empty(&self) -> bool { self.count == 0 }

    /// Number of entries in this response.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn len(&self) -> usize { usize::from(self.count) }
}

/// GP Sink Table Response (server → client 0x0A) header and entries in the
/// Sink Table attribute format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SinkTableResponse<'cfg> {
    /// Entries in this response.
    pub count:       u8,
    /// The encoded entries.
    pub entries:     &'cfg [u8],
    /// Index of the first entry (0xFF for a request by GPD ID).
    pub start_index: u8,
    /// ZCL status (`SUCCESS`, `NOT_FOUND`).
    pub status:      u8,
    /// Non-empty Sink Table entries of the sink.
    pub total:       u8,
}

impl<'cfg> SinkTableResponse<'cfg> {
    /// Decode the header; [`entries`](Self::entries) decodes the entries.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the header is cut short.
    #[inline]
    pub fn decode(buf: &'cfg [u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let status = reader.u8()?;
        let total = reader.u8()?;
        let start_index = reader.u8()?;
        let count = reader.u8()?;
        Ok(Self { count, entries: reader.rest(), start_index, status, total })
    }

    /// The entries; an entry that does not decode ends the iteration with
    /// an error.
    #[inline]
    pub fn entries(&self) -> impl Iterator<Item = Result<SinkEntry>> + 'cfg {
        let mut rest = self.entries;
        let mut failed = false;
        (0..self.count).map_while(move |_| {
            if failed {
                return None;
            }
            Some(match SinkEntry::decode(rest) {
                Ok((entry, used)) => {
                    rest = rest.get(used..).unwrap_or_default();
                    Ok(entry)
                },
                Err(error) => {
                    failed = true;
                    Err(error)
                },
            })
        })
    }
}

/// GP Proxy Table Response (client → server 0x0B): the header and the
/// entries in the Proxy Table attribute format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProxyTableResponse<'cfg> {
    /// Entries in this response.
    pub count:       u8,
    /// The encoded entries.
    pub entries:     &'cfg [u8],
    /// Index of the first entry (0xFF for a request by GPD ID).
    pub start_index: u8,
    /// ZCL status (`SUCCESS`, `NOT_FOUND`).
    pub status:      u8,
    /// Non-empty Proxy Table entries of the proxy.
    pub total:       u8,
}

impl<'cfg> ProxyTableResponse<'cfg> {
    /// Decode the header; [`entries`](Self::entries) splits the entries.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the header is cut short.
    #[inline]
    pub fn decode(buf: &'cfg [u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let status = reader.u8()?;
        let total = reader.u8()?;
        let start_index = reader.u8()?;
        let count = reader.u8()?;
        Ok(Self { count, entries: reader.rest(), start_index, status, total })
    }

    /// The encoded bytes of each entry with the decoded entry; an entry
    /// that does not decode ends the iteration with an error.
    #[inline]
    pub fn entries(&self) -> impl Iterator<Item = Result<(&'cfg [u8], ProxyEntry)>> + 'cfg {
        let mut rest = self.entries;
        let mut failed = false;
        (0..self.count).map_while(move |_| {
            if failed {
                return None;
            }
            Some(match ProxyEntry::decode(rest) {
                Ok((entry, used)) => {
                    let (bytes, tail) = rest.split_at_checked(used).unwrap_or((rest, &[]));
                    rest = tail;
                    Ok((bytes, entry))
                },
                Err(error) => {
                    failed = true;
                    Err(error)
                },
            })
        })
    }
}

/// The number of little-endian cluster IDs in `list`, [`Error::Unsupported`]
/// for an odd length or more than a 4-bit count holds.
fn cluster_count(list: &[u8]) -> Result<u8> {
    let (ids, rest) = list.as_chunks::<2>();
    u8::try_from(ids.len()).ok().filter(|&count| rest.is_empty() && count <= MAX_CLUSTERS).ok_or(Error::Unsupported)
}

/// Whether `NumberOfPairedEndpoints` is a count of the endpoints that follow
/// (1..=0xFC) rather than a special value.
const fn counts_endpoints(number: u8) -> bool {
    number != paired_endpoints::NONE && number < paired_endpoints::RESERVED
}

#[cfg(test)]
mod tests {
    use super::{
        ApplicationId,
        CommunicationMode,
        Error,
        GpdId,
        KeyType,
        PairingConfiguration,
        ProxyEntry,
        ProxyTableResponse,
        SecurityLevel,
        SinkEntry,
        SinkTableResponse,
        TranslationRecord,
        TranslationTableResponse,
        TranslationTableUpdate,
        TtPayload,
        paired_endpoints,
        pairing_action,
        tt_action,
    };

    /// `gecko_sdk`-shaped GP Pairing Configuration: Replace + send GP
    /// Pairing, `SrcID` 0x7C1D3E41, pre-commissioned groupcast to 0x0B84
    /// (derived alias), radius 0, level 3 individual key, counter 0x10,
    /// paired endpoint 1, application information with manufacturer and
    /// model.
    const PAIRING_CONFIG: [u8; 46] = [
        0x0A, // actions: replace | send GP Pairing
        0x10, 0x06, // options: SrcID, pre-commissioned groupcast, security, app info
        0x41, 0x3E, 0x1D, 0x7C, // SrcID
        0x02, // DeviceID: on/off switch
        0x01, 0x84, 0x0B, 0xFF, 0xFF, // 1 group: 0x0B84, alias 0xFFFF
        0x00, // groupcast radius
        0x13, // security options: level 3, key type individual (0b100)
        0x10, 0x00, 0x00, 0x00, // frame counter
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, // key
        0x01, 0x01, // 1 paired endpoint: 1
        0x07, // app info: manufacturer, model, GPD commands
        0x6B, 0x12, // manufacturer
        0x34, 0x00, // model
        0x03, 0x20, 0x21, 0x22, // commands
    ];

    /// GP Translation Table Update, Add, `SrcID` 0x7C1D3E41, two
    /// translations: Toggle → endpoint 2 Level Control Move to Level (with
    /// On/Off) fixed payload, Off → endpoint 1 On/Off derived; index 0xFF as
    /// GP 1.1 sends.
    const TT_UPDATE: [u8; 33] = [
        0x40, 0x00, // options: SrcID, Add, 2 translations
        0x41, 0x3E, 0x1D, 0x7C, // SrcID
        0xFF, 0x22, 0x02, 0x04, 0x01, 0x08, 0x00, 0x04, 0x03, 0x80, 0x0A, 0x00, // T1
        0xFF, 0x20, 0x01, 0x04, 0x01, 0x06, 0x00, 0x00, 0xFE, // T2
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // padding replaced below
    ];

    #[test]
    fn pairing_configuration_round_trips() {
        let config = assert_ok!(PairingConfiguration::decode(&PAIRING_CONFIG));
        assert_eq!(config.action(), pairing_action::REPLACE);
        assert!(config.send_gp_pairing());
        assert_eq!(config.gpd_id, GpdId::SrcId(0x7C1D_3E41));
        assert_eq!(config.communication_mode, CommunicationMode::CommissionedGroupcast);
        assert_eq!(config.group_list().collect::<heapless::Vec<_, 2>>(), [(0x0B84, 0xFFFF)]);
        let security = assert_some!(config.security);
        assert_eq!((security.level, security.key_type), (SecurityLevel::Encrypted, KeyType::IndividualKey));
        assert_eq!(config.frame_counter, Some(0x10));
        assert_eq!(config.paired_endpoints, &[0x01]);
        let info = assert_some!(config.application_information);
        assert_eq!((info.manufacturer_id, info.model_id), (Some(0x126B), Some(0x0034)));
        assert_eq!(info.gpd_commands, &[0x20, 0x21, 0x22]);
        let mut out = [0_u8; 64];
        let len = assert_ok!(config.encode(&mut out));
        assert_eq!(out.get(..len), Some(&PAIRING_CONFIG[..]));
    }

    #[test]
    fn pairing_configuration_minimal_and_special_endpoint_counts() {
        // Remove GPD, SrcID, derived groupcast, no security, radius, 0xFE.
        let raw = [0x04, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0xFE];
        let config = assert_ok!(PairingConfiguration::decode(&raw));
        assert_eq!(config.action(), pairing_action::REMOVE_GPD);
        assert!(!config.send_gp_pairing());
        assert_eq!(config.communication_mode, CommunicationMode::DerivedGroupcast);
        assert_eq!(config.number_of_paired_endpoints, paired_endpoints::SINK_DERIVES);
        assert_eq!(config.paired_endpoints, &[]);
        let mut out = [0_u8; 16];
        let len = assert_ok!(config.encode(&mut out));
        assert_eq!(out.get(..len), Some(&raw[..]));
        // Truncated, trailing, IEEE application id.
        assert_eq!(PairingConfiguration::decode(assert_some!(raw.get(..9))), Err(Error::Truncated));
        let mut long = [0_u8; 11];
        assert_some!(long.get_mut(..10)).copy_from_slice(&raw);
        assert_eq!(PairingConfiguration::decode(&long), Err(Error::TrailingBytes));
        let ieee = [0x01, 0x02, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 0x01, 0x02, 0x00, 0x00];
        let ieee_config = assert_ok!(PairingConfiguration::decode(&ieee));
        assert_eq!(ieee_config.gpd_id, GpdId::Ieee { endpoint: 1, ieee: [1, 2, 3, 4, 5, 6, 7, 8] });
        assert_eq!(ieee_config.communication_mode, CommunicationMode::FullUnicast);
    }

    #[test]
    fn pairing_configuration_switch_info_and_application_description() {
        // Extend, sequence number capability (counter without security),
        // app info: cluster list (1 server 0x0402, 1 client 0x0006), switch
        // information (2 bytes), application description (1 of 1 report).
        let raw = [
            0x01, 0x28, 0x04, 0x11, 0x22, 0x33, 0x44, 0x30, 0x05, 0x05, 0x00, 0x00, 0x00, 0x00, 0x38, 0x11, 0x02, 0x04,
            0x06, 0x00, 0x02, 0x41, 0x0F, 0x01, 0x01, 0xAA, 0xBB,
        ];
        let config = assert_ok!(PairingConfiguration::decode(&raw));
        assert_eq!(config.frame_counter, Some(5));
        assert!(config.mac_seq_cap && config.security.is_none());
        let info = assert_some!(config.application_information);
        assert_eq!(info.server_clusters, &[0x02, 0x04]);
        assert_eq!(info.client_clusters, &[0x06, 0x00]);
        assert_eq!(info.switch_information, &[0x41, 0x0F]);
        assert_eq!(info.application_description, Some((1, 1, &[0xAA, 0xBB][..])));
        let mut out = [0_u8; 64];
        let len = assert_ok!(config.encode(&mut out));
        assert_eq!(out.get(..len), Some(&raw[..]));
    }

    #[test]
    fn translation_table_update_round_trips() {
        let raw = assert_some!(TT_UPDATE.get(..27));
        let update = assert_ok!(TranslationTableUpdate::decode(raw));
        assert_eq!(update.gpd_id, GpdId::SrcId(0x7C1D_3E41));
        assert_eq!((update.action, update.len(), update.additional_info), (tt_action::ADD, 2, false));
        let records: heapless::Vec<_, 2> = update.translations().collect();
        let [toggle, off] = assert_ok!(<[TranslationRecord<'_>; 2]>::try_from(records.as_slice()));
        assert_eq!(toggle.index, 0xFF);
        assert_eq!(toggle.key(), (0x22, 0x02, 0x0104, 0x0008));
        assert_eq!(toggle.zcl_command, 0x04);
        assert_eq!(toggle.payload, TtPayload::Fixed(&[0x80, 0x0A, 0x00]));
        assert_eq!(off.payload, TtPayload::Derived);
        let mut out = [0_u8; 64];
        let len = assert_ok!(TranslationTableUpdate::encode(&update.gpd_id, update.action, &records, &mut out));
        assert_eq!(out.get(..len), Some(raw));
        // Count larger than the records, trailing bytes, reserved bits.
        assert_eq!(TranslationTableUpdate::decode(assert_some!(raw.get(..26))), Err(Error::Truncated));
        assert_eq!(TranslationTableUpdate::decode(assert_some!(TT_UPDATE.get(..28))), Err(Error::TrailingBytes));
        let mut reserved = [0_u8; 27];
        reserved.copy_from_slice(raw);
        *assert_some!(reserved.get_mut(1)) = 0x02;
        assert_eq!(TranslationTableUpdate::decode(&reserved), Err(Error::Unsupported));
    }

    #[test]
    fn translation_table_update_with_additional_information_block() {
        let raw = [
            0x28, 0x01, // SrcID, Replace, 1 translation, additional info
            0x01, 0x00, 0x00, 0x00, 0xFF, 0x69, 0x01, 0x04, 0x01, 0x06, 0x00, 0x02, 0x00, 0x03, 0x01, 0x01, 0x01,
        ];
        let update = assert_ok!(TranslationTableUpdate::decode(&raw));
        assert!(update.additional_info);
        let record = assert_some!(update.translations().next());
        assert_eq!(record.additional_info, Some(&[0x01, 0x01, 0x01][..]));
        assert_eq!(record.payload, TtPayload::Fixed(&[]));
    }

    #[test]
    fn translation_table_response_round_trips() {
        let mut out = [0_u8; 64];
        let record = TranslationRecord {
            additional_info: None,
            cluster:         0x0006,
            endpoint:        0x02,
            gpd_command:     0x22,
            index:           0xFF,
            payload:         TtPayload::CopyGpd,
            profile:         0x0104,
            zcl_command:     0x02,
        };
        let id = GpdId::SrcId(0x0102_0304);
        let header = assert_ok!(TranslationTableResponse::encode_header(&mut out, 0, ApplicationId::SrcId, 3, 1, 1));
        let entry =
            assert_ok!(TranslationTableResponse::encode_entry(&id, &record, assert_some!(out.get_mut(header..))));
        let len = header.saturating_add(entry);
        assert_eq!(
            out.get(..len),
            Some(
                &[0x00, 0x00, 0x03, 0x01, 0x01, 0x04, 0x03, 0x02, 0x01, 0x22, 0x02, 0x04, 0x01, 0x06, 0x00, 0x02, 0xFF]
                    [..]
            )
        );
        let response = assert_ok!(TranslationTableResponse::decode(assert_some!(out.get(..len))));
        assert_eq!((response.status, response.total, response.start_index, response.len()), (0, 3, 1, 1));
        assert_eq!(response.entries().next(), Some((id, record)));
        // NOT_FOUND without entries (gecko_sdk layout).
        let not_found = assert_ok!(TranslationTableResponse::decode(&[0x8B, 0x00, 0x00, 0x00, 0x00]));
        assert_eq!((not_found.status, not_found.len()), (0x8B, 0));
    }

    #[test]
    fn sink_table_response_decodes() {
        let mut entry = SinkEntry::new(GpdId::SrcId(0x1122_3344));
        entry.device_id = 0x02;
        let mut out = [0_u8; 64];
        let (header, body) = assert_some!(out.split_at_mut_checked(4));
        header.copy_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let len = assert_ok!(entry.encode(body)).saturating_add(4);
        let response = assert_ok!(SinkTableResponse::decode(assert_some!(out.get(..len))));
        assert_eq!((response.status, response.total, response.start_index, response.count), (0, 1, 0, 1));
        assert_eq!(response.entries().count(), 1);
        let first = assert_ok!(assert_some!(response.entries().next()));
        assert_eq!(first.gpd_id, entry.gpd_id);
        // A count beyond the entries ends with an error.
        *assert_some!(out.get_mut(3)) = 2;
        let overcounted = assert_ok!(SinkTableResponse::decode(assert_some!(out.get(..len))));
        assert!(matches!(overcounted.entries().nth(1), Some(Err(_))));
    }

    #[test]
    fn proxy_table_response_decodes() {
        let entry = ProxyEntry::new(GpdId::SrcId(0x5566_7788));
        let mut out = [0_u8; 80];
        let (header, body) = assert_some!(out.split_at_mut_checked(4));
        header.copy_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let entry_len = assert_ok!(entry.encode(body));
        let response = assert_ok!(ProxyTableResponse::decode(assert_some!(out.get(..entry_len.saturating_add(4)))));
        let (bytes, decoded) = assert_ok!(assert_some!(response.entries().next()));
        assert_eq!(bytes.len(), entry_len);
        assert_eq!(decoded.gpd_id, entry.gpd_id);
    }
}
