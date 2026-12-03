//! GPD commissioning and sensor command payloads (GP spec A.4.2.1, A.4.2.3).
//!
//! Layouts match zigpy's `zigpy.zgp.commands` schemas.

use crate::{
    Error,
    Result,
    codec::{Reader, Writer, flag},
    types::{KeyType, SecurityLevel},
};
use zigbee_crypto::AesKey;

/// Maximum number of server or client clusters (4-bit count).
pub const MAX_COMMISSIONING_CLUSTERS: usize = 15;
/// Maximum number of GPD command IDs carried in a Commissioning command.
pub const MAX_COMMISSIONING_COMMANDS: usize = 16;

/// Application information: an Application Description command follows.
const APP_DESCRIPTION_FOLLOWS: u8 = 0x20;
/// Application information: cluster lists present.
const APP_CLUSTERS: u8 = 0x08;
/// Application information: GPD command list present.
const APP_GPD_COMMANDS: u8 = 0x04;
/// Application information: manufacturer ID present.
const APP_MANUFACTURER_ID: u8 = 0x01;
/// Application information: model ID present.
const APP_MODEL_ID: u8 = 0x02;
/// Application information: switch information present.
const APP_SWITCH_INFO: u8 = 0x10;
/// Extended options: the GPD key is TC-LK protected (a MIC follows it).
const EXT_KEY_ENCRYPTED: u8 = 0x40;
/// Extended options: GPD key present.
const EXT_KEY_PRESENT: u8 = 0x20;
/// Extended options: shift of the key type sub-field (bits 2-4).
const EXT_KEY_TYPE_SHIFT: u32 = 2;
/// Extended options: GPD outgoing counter present.
const EXT_OUTGOING_COUNTER: u8 = 0x80;
/// The first IEEE 802.15.4 2.4 GHz channel.
const FIRST_CHANNEL: u8 = 11;
/// The last IEEE 802.15.4 2.4 GHz channel.
const LAST_CHANNEL: u8 = 26;
/// Channel Configuration: the Basic flag.
const CHANNEL_BASIC: u8 = 0x10;
/// Channel request and configuration: the channel offset sub-field.
const CHANNEL_MASK: u8 = 0x0F;
/// Channel Request: shift of the second next channel sub-field.
const CHANNEL_SECOND_SHIFT: u32 = 4;
/// Options: application information present.
const OPT_APP_INFO: u8 = 0x04;
/// Options: extended options present.
const OPT_EXTENDED: u8 = 0x80;
/// Options: fixed location.
const OPT_FIXED_LOCATION: u8 = 0x40;
/// Options: MAC sequence number capability.
const OPT_MAC_SEQ: u8 = 0x01;
/// Options: PAN ID request.
const OPT_PAN_ID_REQUEST: u8 = 0x10;
/// Options: `RxOnCapability`.
const OPT_RX_ON: u8 = 0x02;
/// Options: GP security key request.
const OPT_SECURITY_KEY_REQUEST: u8 = 0x20;
/// Commissioning Reply options: key encrypted (MIC and counter follow).
const REPLY_KEY_ENCRYPTED: u8 = 0x04;
/// Commissioning Reply options: GPD key present.
const REPLY_KEY_PRESENT: u8 = 0x02;
/// Commissioning Reply options: shift of the key type sub-field (bits 5-7).
const REPLY_KEY_TYPE_SHIFT: u32 = 5;
/// Commissioning Reply options: PAN ID present.
const REPLY_PAN_ID: u8 = 0x01;
/// Commissioning Reply options: shift of the security level sub-field
/// (bits 3-4).
const REPLY_SECURITY_LEVEL_SHIFT: u32 = 3;
/// Switch information: the contacts sub-field.
const SWITCH_CONTACTS_MASK: u8 = 0x0F;
/// Switch information: length of the configuration and contact status.
const SWITCH_INFO_LEN: u8 = 2;
/// Switch information: the largest switch type (2 bits).
const SWITCH_TYPE_MAX: u8 = 0x03;
/// Switch information: shift of the switch type sub-field (bits 4-5).
const SWITCH_TYPE_SHIFT: u32 = 4;
/// ZCL data type `int16`.
const ZCL_INT16: u8 = 0x29;
/// ZCL data type `uint16`.
const ZCL_UINT16: u8 = 0x21;
/// ZCL data type `uint8`.
const ZCL_UINT8: u8 = 0x20;

/// Security settings advertised by the GPD in a Commissioning command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime, kufuchs1/pmg24_rust and the golden-vector tests build it with struct literals"
)]
#[expect(
    clippy::module_name_repetitions,
    reason = "the name of the GPD Commissioning command's security fields, which zigbee-runtime and kufuchs1/pmg24_rust \
              import as `CommissioningSecurity`"
)]
pub struct CommissioningSecurity {
    /// The GPD key: `(key, Some(mic))` when TC-LK protected, `(key, None)`
    /// when sent in the clear.
    pub key:              Option<(AesKey, Option<u32>)>,
    /// Key type of the advertised key.
    pub key_type:         KeyType,
    /// Security level the GPD will use.
    pub level:            SecurityLevel,
    /// GPD outgoing security frame counter.
    pub outgoing_counter: Option<u32>,
}

impl CommissioningSecurity {
    /// Decode the extended options and the fields they announce.
    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let extended = reader.u8()?;
        let level = SecurityLevel::from_bits(extended);
        if level == SecurityLevel::Reserved {
            return Err(Error::Unsupported);
        }
        let key_type = KeyType::from_bits(extended >> EXT_KEY_TYPE_SHIFT)?;
        let key = if extended & EXT_KEY_PRESENT != 0 {
            let key = reader.array::<16>()?;
            let mic = if extended & EXT_KEY_ENCRYPTED != 0 { Some(reader.u32()?) } else { None };
            Some((key, mic))
        } else {
            None
        };
        let outgoing_counter = if extended & EXT_OUTGOING_COUNTER != 0 { Some(reader.u32()?) } else { None };
        Ok(Self { key, key_type, level, outgoing_counter })
    }

    /// Encode the extended options and the fields they announce.
    fn write(&self, writer: &mut Writer<'_>) -> Result<()> {
        if self.level == SecurityLevel::Reserved {
            return Err(Error::Unsupported);
        }
        let encrypted = self.key.is_some_and(|(_, mic)| mic.is_some());
        writer.u8(u8::from(self.level)
            | (u8::from(self.key_type) << EXT_KEY_TYPE_SHIFT)
            | flag(self.key.is_some(), EXT_KEY_PRESENT)
            | flag(encrypted, EXT_KEY_ENCRYPTED)
            | flag(self.outgoing_counter.is_some(), EXT_OUTGOING_COUNTER))?;
        if let Some((key, mic)) = self.key {
            writer.bytes(&key)?;
            if let Some(protection) = mic {
                writer.u32(protection)?;
            }
        }
        if let Some(counter) = self.outgoing_counter {
            writer.u32(counter)?;
        }
        Ok(())
    }
}

/// Generic switch information (Figure 114/115).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SwitchInformation {
    /// Current contact status bitmap.
    pub contact_status: u8,
    /// Number of contacts (0-15).
    pub num_contacts:   u8,
    /// Switch type (0 button, 1 rocker).
    pub switch_type:    u8,
}

/// Server and client cluster lists of a Commissioning command.
type ClusterLists = (heapless::Vec<u16, MAX_COMMISSIONING_CLUSTERS>, heapless::Vec<u16, MAX_COMMISSIONING_CLUSTERS>);

/// Application information of a Commissioning command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the golden-vector tests (tests/zigpy_vectors.rs) build it with a struct literal and \
              `..ApplicationInfo::default()`"
)]
pub struct ApplicationInfo {
    /// An Application Description (0xE4) command follows.
    pub app_description_follows: bool,
    /// Server and client cluster lists.
    pub clusters:                Option<ClusterLists>,
    /// Supported GPD command IDs.
    pub gpd_commands:            Option<heapless::Vec<u8, MAX_COMMISSIONING_COMMANDS>>,
    /// Manufacturer ID.
    pub manufacturer_id:         Option<u16>,
    /// Model ID.
    pub model_id:                Option<u16>,
    /// Switch information.
    pub switch_info:             Option<SwitchInformation>,
}

impl ApplicationInfo {
    /// Decode the application information field and the fields it announces.
    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let bits = reader.u8()?;
        let mut info = Self { app_description_follows: bits & APP_DESCRIPTION_FOLLOWS != 0, ..Self::default() };
        if bits & APP_MANUFACTURER_ID != 0 {
            info.manufacturer_id = Some(reader.u16()?);
        }
        if bits & APP_MODEL_ID != 0 {
            info.model_id = Some(reader.u16()?);
        }
        if bits & APP_GPD_COMMANDS != 0 {
            let count = usize::from(reader.u8()?);
            info.gpd_commands = Some(heapless::Vec::from_slice(reader.bytes(count)?).ok().ok_or(Error::BufferFull)?);
        }
        if bits & APP_CLUSTERS != 0 {
            let counts = reader.u8()?;
            info.clusters = Some((read_clusters(reader, counts & 0x0F)?, read_clusters(reader, counts >> 4_u32)?));
        }
        if bits & APP_SWITCH_INFO != 0 {
            let len = reader.u8()?;
            if len < SWITCH_INFO_LEN {
                return Err(Error::Truncated);
            }
            let configuration = reader.u8()?;
            let contact_status = reader.u8()?;
            // Tolerate future extensions of the switch info block.
            reader.bytes(usize::from(len.saturating_sub(SWITCH_INFO_LEN)))?;
            info.switch_info = Some(SwitchInformation {
                contact_status,
                num_contacts: configuration & SWITCH_CONTACTS_MASK,
                switch_type: (configuration >> SWITCH_TYPE_SHIFT) & SWITCH_TYPE_MAX,
            });
        }
        Ok(info)
    }

    /// Encode the application information field and the fields it
    /// announces.
    fn write(&self, writer: &mut Writer<'_>) -> Result<()> {
        writer.u8(flag(self.manufacturer_id.is_some(), APP_MANUFACTURER_ID)
            | flag(self.model_id.is_some(), APP_MODEL_ID)
            | flag(self.gpd_commands.is_some(), APP_GPD_COMMANDS)
            | flag(self.clusters.is_some(), APP_CLUSTERS)
            | flag(self.switch_info.is_some(), APP_SWITCH_INFO)
            | flag(self.app_description_follows, APP_DESCRIPTION_FOLLOWS))?;
        if let Some(manufacturer) = self.manufacturer_id {
            writer.u16(manufacturer)?;
        }
        if let Some(model) = self.model_id {
            writer.u16(model)?;
        }
        if let Some(commands) = self.gpd_commands.as_ref() {
            writer.u8(commands.len().truncate())?;
            writer.bytes(commands)?;
        }
        if let Some(clusters) = self.clusters.as_ref() {
            let server_count: u8 = clusters.0.len().truncate();
            let client_count: u8 = clusters.1.len().truncate();
            writer.u8(server_count | (client_count << 4_u32))?;
            for &cluster in clusters.0.iter().chain(&clusters.1) {
                writer.u16(cluster)?;
            }
        }
        if let Some(switch) = self.switch_info {
            if switch.num_contacts > SWITCH_CONTACTS_MASK || switch.switch_type > SWITCH_TYPE_MAX {
                return Err(Error::Unsupported);
            }
            writer.u8(SWITCH_INFO_LEN)?;
            writer.u8(switch.num_contacts | (switch.switch_type << SWITCH_TYPE_SHIFT))?;
            writer.u8(switch.contact_status)?;
        }
        Ok(())
    }
}

/// GPD Commissioning command (0xE0) payload.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime, kufuchs1/pmg24_rust and the golden-vector tests build it with struct literals"
)]
#[expect(
    clippy::module_name_repetitions,
    reason = "the payload of the GPD Commissioning command, which zigbee-runtime and kufuchs1/pmg24_rust import as \
              `CommissioningPayload`"
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per option bit of the command; zigbee-runtime and kufuchs1/pmg24_rust set them by name"
)]
pub struct CommissioningPayload {
    /// Application information.
    pub app_info:               Option<ApplicationInfo>,
    /// GPD `DeviceID`.
    pub device_id:              u8,
    /// GPD is not moving.
    pub fixed_location:         bool,
    /// GPD MAC sequence number is incremental.
    pub mac_seq_num_capability: bool,
    /// GPD requests a PAN ID.
    pub pan_id_request:         bool,
    /// GPD can receive (bidirectional).
    pub rx_on_capability:       bool,
    /// Security information (Extended Options).
    pub security:               Option<CommissioningSecurity>,
    /// GPD requests a GP security key.
    pub security_key_request:   bool,
}

impl CommissioningPayload {
    /// Strictly decode a Commissioning command payload (without 0xE0).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field, [`Error::Unsupported`] for the
    /// reserved security level or key type and [`Error::BufferFull`] for more
    /// commands or clusters than the lists hold.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let device_id = reader.u8()?;
        let options = reader.u8()?;
        let security = if options & OPT_EXTENDED != 0 { Some(CommissioningSecurity::read(&mut reader)?) } else { None };
        let app_info = if options & OPT_APP_INFO != 0 { Some(ApplicationInfo::read(&mut reader)?) } else { None };
        reader.finish()?;
        Ok(Self {
            app_info,
            device_id,
            fixed_location: options & OPT_FIXED_LOCATION != 0,
            mac_seq_num_capability: options & OPT_MAC_SEQ != 0,
            pan_id_request: options & OPT_PAN_ID_REQUEST != 0,
            rx_on_capability: options & OPT_RX_ON != 0,
            security,
            security_key_request: options & OPT_SECURITY_KEY_REQUEST != 0,
        })
    }

    /// Encode (without the 0xE0 command ID) into `out`.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small and
    /// [`Error::Unsupported`] for the reserved security level or switch
    /// information out of range.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.u8(self.device_id)?;
        writer.u8(flag(self.mac_seq_num_capability, OPT_MAC_SEQ)
            | flag(self.rx_on_capability, OPT_RX_ON)
            | flag(self.app_info.is_some(), OPT_APP_INFO)
            | flag(self.pan_id_request, OPT_PAN_ID_REQUEST)
            | flag(self.security_key_request, OPT_SECURITY_KEY_REQUEST)
            | flag(self.fixed_location, OPT_FIXED_LOCATION)
            | flag(self.security.is_some(), OPT_EXTENDED))?;
        if let Some(security) = self.security.as_ref() {
            security.write(&mut writer)?;
        }
        if let Some(info) = self.app_info.as_ref() {
            info.write(&mut writer)?;
        }
        Ok(writer.len())
    }
}

/// GPD Commissioning Reply command (0xF0) payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the GPD Commissioning Reply command, which zigbee-runtime's tests import as `CommissioningReply`"
)]
pub struct CommissioningReply {
    /// Key: `(key, Some((mic, frame_counter)))` when TC-LK protected.
    pub key:            Option<(AesKey, Option<(u32, u32)>)>,
    /// Key type.
    pub key_type:       KeyType,
    /// PAN ID.
    pub pan_id:         Option<u16>,
    /// Security level to use.
    pub security_level: SecurityLevel,
}

impl CommissioningReply {
    /// Strictly decode (without the 0xF0 command ID).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short, [`Error::TrailingBytes`]
    /// when bytes follow the last field and [`Error::Unsupported`] for a
    /// reserved key type.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u8()?;
        let security_level = SecurityLevel::from_bits(options >> REPLY_SECURITY_LEVEL_SHIFT);
        let key_type = KeyType::from_bits(options >> REPLY_KEY_TYPE_SHIFT)?;
        let pan_id = if options & REPLY_PAN_ID != 0 { Some(reader.u16()?) } else { None };
        let key = if options & REPLY_KEY_PRESENT != 0 {
            let key = reader.array::<16>()?;
            let protection = if options & REPLY_KEY_ENCRYPTED != 0 {
                let mic = reader.u32()?;
                let counter = if security_level.is_protected() { reader.u32()? } else { 0 };
                Some((mic, counter))
            } else {
                None
            };
            Some((key, protection))
        } else {
            None
        };
        reader.finish()?;
        Ok(Self { key, key_type, pan_id, security_level })
    }

    /// Encode (without the 0xF0 command ID).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        let encrypted = self.key.is_some_and(|(_, protection)| protection.is_some());
        writer.u8(flag(self.pan_id.is_some(), REPLY_PAN_ID)
            | flag(self.key.is_some(), REPLY_KEY_PRESENT)
            | flag(encrypted, REPLY_KEY_ENCRYPTED)
            | (u8::from(self.security_level) << REPLY_SECURITY_LEVEL_SHIFT)
            | (u8::from(self.key_type) << REPLY_KEY_TYPE_SHIFT))?;
        if let Some(pan_id) = self.pan_id {
            writer.u16(pan_id)?;
        }
        if let Some((key, protection)) = self.key {
            writer.bytes(&key)?;
            if let Some((mic, counter)) = protection {
                writer.u32(mic)?;
                if self.security_level.is_protected() {
                    writer.u32(counter)?;
                }
            }
        }
        Ok(writer.len())
    }
}

/// Builder for GPD Attribute Reporting (0xA0) / Manufacturer-specific
/// Attribute Reporting (0xA1) payloads.
pub struct AttributeReport<'buf> {
    /// The payload written so far.
    writer: Writer<'buf>,
}

impl<'buf> AttributeReport<'buf> {
    /// Finish, returning the payload length.
    #[inline]
    #[must_use = "the length is the part of the buffer to send"]
    pub const fn finish(self) -> usize { self.writer.len() }

    /// Append an `int16` attribute (ZCL type 0x29).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the record does not fit.
    #[inline]
    pub fn int16(self, attr_id: u16, value: i16) -> Result<Self> {
        self.record(attr_id, ZCL_INT16, &value.to_le_bytes())
    }

    /// Start a 0xA0 payload for `cluster_id`.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the cluster ID does not fit.
    #[inline]
    pub fn new(out: &'buf mut [u8], cluster_id: u16) -> Result<Self> {
        let mut writer = Writer::new(out);
        writer.u16(cluster_id)?;
        Ok(Self { writer })
    }

    /// Start a 0xA1 payload.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the header does not fit.
    #[inline]
    pub fn new_manufacturer(out: &'buf mut [u8], manufacturer: u16, cluster_id: u16) -> Result<Self> {
        let mut writer = Writer::new(out);
        writer.u16(manufacturer)?;
        writer.u16(cluster_id)?;
        Ok(Self { writer })
    }

    /// Append a raw attribute record (attribute ID, ZCL data type, value).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the record does not fit.
    #[inline]
    pub fn record(mut self, attr_id: u16, data_type: u8, value: &[u8]) -> Result<Self> {
        self.writer.u16(attr_id)?;
        self.writer.u8(data_type)?;
        self.writer.bytes(value)?;
        Ok(self)
    }

    /// Append a `uint16` attribute (ZCL type 0x21).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the record does not fit.
    #[inline]
    pub fn uint16(self, attr_id: u16, value: u16) -> Result<Self> {
        self.record(attr_id, ZCL_UINT16, &value.to_le_bytes())
    }

    /// Append a `uint8` attribute (ZCL type 0x20).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the record does not fit.
    #[inline]
    pub fn uint8(self, attr_id: u16, value: u8) -> Result<Self> { self.record(attr_id, ZCL_UINT8, &[value]) }
}

/// Builder for GPD Multi-Cluster Reporting (0xA2) / Manufacturer-specific
/// Multi-Cluster Reporting (0xA3) payloads (GP spec A.4.2.3.3, zigpy
/// `GPMultiClusterReportingPayload`).
///
/// The payload is a list of `(cluster ID, attribute ID, ZCL data type,
/// value)` records, so one GPDF can carry e.g. temperature and humidity.
pub struct MultiClusterReport<'buf> {
    /// The payload written so far.
    writer: Writer<'buf>,
}

impl<'buf> MultiClusterReport<'buf> {
    /// Finish, returning the payload length.
    #[inline]
    #[must_use = "the length is the part of the buffer to send"]
    pub const fn finish(self) -> usize { self.writer.len() }

    /// Append an `int16` record (ZCL type 0x29).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the record does not fit.
    #[inline]
    pub fn int16(self, cluster_id: u16, attr_id: u16, value: i16) -> Result<Self> {
        self.record(cluster_id, attr_id, ZCL_INT16, &value.to_le_bytes())
    }

    /// Start a 0xA2 payload.
    #[inline]
    #[must_use = "the builder writes nothing until records are appended"]
    pub const fn new(out: &'buf mut [u8]) -> Self { Self { writer: Writer::new(out) } }

    /// Start a 0xA3 payload.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the manufacturer code does not fit.
    #[inline]
    pub fn new_manufacturer(out: &'buf mut [u8], manufacturer: u16) -> Result<Self> {
        let mut writer = Writer::new(out);
        writer.u16(manufacturer)?;
        Ok(Self { writer })
    }

    /// Append a raw record.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the record does not fit.
    #[inline]
    pub fn record(mut self, cluster_id: u16, attr_id: u16, data_type: u8, value: &[u8]) -> Result<Self> {
        self.writer.u16(cluster_id)?;
        self.writer.u16(attr_id)?;
        self.writer.u8(data_type)?;
        self.writer.bytes(value)?;
        Ok(self)
    }

    /// Append a `uint16` record (ZCL type 0x21).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the record does not fit.
    #[inline]
    pub fn uint16(self, cluster_id: u16, attr_id: u16, value: u16) -> Result<Self> {
        self.record(cluster_id, attr_id, ZCL_UINT16, &value.to_le_bytes())
    }

    /// Append a `uint8` record (ZCL type 0x20).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the record does not fit.
    #[inline]
    pub fn uint8(self, cluster_id: u16, attr_id: u16, value: u8) -> Result<Self> {
        self.record(cluster_id, attr_id, ZCL_UINT8, &[value])
    }
}

/// Decode a GPD Channel Configuration (0xF3) payload byte into the
/// IEEE 802.15.4 operational channel and the Basic flag.
#[inline]
#[must_use = "the channel is only decoded"]
pub const fn channel_configuration(byte: u8) -> (u8, bool) {
    ((byte & CHANNEL_MASK).saturating_add(FIRST_CHANNEL), byte & CHANNEL_BASIC != 0)
}

/// The 4-bit offset of a 2.4 GHz channel from channel 11.
const fn channel_offset(channel: u8) -> Result<u8> {
    if channel >= FIRST_CHANNEL && channel <= LAST_CHANNEL {
        Ok(channel.saturating_sub(FIRST_CHANNEL))
    } else {
        Err(Error::Unsupported)
    }
}

/// GPD Channel Request (0xE3) payload byte.
///
/// # Errors
///
/// [`Error::Unsupported`] when a channel is outside 11..=26.
#[inline]
pub fn channel_request(next_channel: u8, second_next_channel: u8) -> Result<u8> {
    let next = channel_offset(next_channel)?;
    let second = channel_offset(second_next_channel)?;
    Ok(next | (second << CHANNEL_SECOND_SHIFT))
}

/// Encode a GPD Channel Configuration (0xF3) payload byte.
///
/// # Errors
///
/// [`Error::Unsupported`] when `channel` is outside 11..=26.
#[inline]
pub fn encode_channel_configuration(channel: u8, basic: bool) -> Result<u8> {
    Ok(channel_offset(channel)? | flag(basic, CHANNEL_BASIC))
}

/// The `count` little-endian cluster IDs at the reader.
fn read_clusters(reader: &mut Reader<'_>, count: u8) -> Result<heapless::Vec<u16, MAX_COMMISSIONING_CLUSTERS>> {
    let mut clusters = heapless::Vec::new();
    for _ in 0..count {
        clusters.push(reader.u16()?).ok().ok_or(Error::BufferFull)?;
    }
    Ok(clusters)
}

#[cfg(test)]
mod tests {
    use super::{
        ApplicationInfo,
        AttributeReport,
        CommissioningPayload,
        CommissioningReply,
        CommissioningSecurity,
        Error,
        KeyType,
        MultiClusterReport,
        SecurityLevel,
        channel_configuration,
        channel_request,
        encode_channel_configuration,
    };

    #[test]
    fn multi_cluster_report_layout() {
        let mut buf = [0_u8; 32];
        let report = assert_ok!(MultiClusterReport::new(&mut buf).int16(0x0402, 0x0000, -125));
        let len = assert_ok!(report.uint16(0x0405, 0x0000, 4875)).finish();
        assert_eq!(
            buf.get(..len),
            Some(&[0x02, 0x04, 0x00, 0x00, 0x29, 0x83, 0xFF, 0x05, 0x04, 0x00, 0x00, 0x21, 0x0B, 0x13][..])
        );
        let mut small = [0_u8; 6];
        assert_eq!(MultiClusterReport::new(&mut small).int16(0x0402, 0, 1).err(), Some(Error::BufferFull));
    }

    #[test]
    fn commissioning_round_trip() {
        let mut commands = heapless::Vec::new();
        assert!(commands.extend_from_slice(&[0xA0, 0xA1]).is_ok(), "two commands fit");
        let payload = CommissioningPayload {
            app_info:               Some(ApplicationInfo {
                gpd_commands: Some(commands),
                manufacturer_id: Some(0x6D6B),
                model_id: Some(0xF300),
                ..ApplicationInfo::default()
            }),
            device_id:              0xFE,
            fixed_location:         true,
            mac_seq_num_capability: true,
            pan_id_request:         false,
            rx_on_capability:       false,
            security:               Some(CommissioningSecurity {
                key:              Some(([0x11; 16], Some(0xDEAD_BEEF))),
                key_type:         KeyType::IndividualKey,
                level:            SecurityLevel::Encrypted,
                outgoing_counter: Some(5),
            }),
            security_key_request:   false,
        };
        let mut buf = [0_u8; 64];
        let len = assert_ok!(payload.encode(&mut buf));
        assert_eq!(buf.get(..3), Some(&[0xFE, 0xC5, 0xF3][..]));
        assert_eq!(CommissioningPayload::decode(assert_some!(buf.get(..len))), Ok(payload));
    }

    #[test]
    fn reply_round_trip() {
        let reply = CommissioningReply {
            key:            Some(([7; 16], Some((1, 2)))),
            key_type:       KeyType::IndividualKey,
            pan_id:         None,
            security_level: SecurityLevel::Encrypted,
        };
        let mut buf = [0_u8; 32];
        let len = assert_ok!(reply.encode(&mut buf));
        assert_eq!(len, 1 + 16 + 4 + 4);
        assert_eq!(CommissioningReply::decode(assert_some!(buf.get(..len))), Ok(reply));
    }

    #[test]
    fn attribute_report_layout() {
        let mut buf = [0_u8; 16];
        let report = assert_ok!(AttributeReport::new(&mut buf, 0x0402));
        let len = assert_ok!(report.int16(0x0000, 2150)).finish();
        assert_eq!(buf.get(..len), Some(&[0x02, 0x04, 0x00, 0x00, 0x29, 0x66, 0x08][..]));
    }

    #[test]
    fn channel_bytes() {
        assert_eq!(channel_request(15, 20), Ok(0x94));
        assert_eq!(channel_request(10, 20), Err(Error::Unsupported));
        assert_eq!(channel_configuration(0x14), (15, true));
        assert_eq!(encode_channel_configuration(26, false), Ok(0x0F));
        assert_eq!(encode_channel_configuration(27, false), Err(Error::Unsupported));
    }
}
