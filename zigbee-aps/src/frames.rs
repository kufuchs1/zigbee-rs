//! APS frame construction and parsing.
//!
//! Implements APS frame header encoding/decoding per Zigbee PRO R22 spec
//! Chapter 2.2.5. The APS frame sits inside the NWK payload.
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │ APS Frame Control (1 byte)                                  │
//! │  ├── Frame Type       (bits 0-1)                            │
//! │  ├── Delivery Mode    (bits 2-3)                            │
//! │  ├── Ack Format       (bit 4)                               │
//! │  ├── Security         (bit 5)                               │
//! │  ├── Ack Request      (bit 6)                               │
//! │  └── Extended Header  (bit 7)                               │
//! ├─────────────────────────────────────────────────────────────┤
//! │ Dst Endpoint (1 byte) — present if unicast/ack              │
//! │ Group Address (2 bytes LE) — present if group delivery      │
//! │ Cluster ID (2 bytes LE) — present if data/ack               │
//! │ Profile ID (2 bytes LE) — present if data/ack               │
//! │ Src Endpoint (1 byte) — present if data/ack/cmd             │
//! │ APS Counter (1 byte)                                        │
//! │ [Extended Header] — if ext_header bit set                   │
//! └─────────────────────────────────────────────────────────────┘
//! ```

/// Fragmentation sub-field: the frame is not fragmented.
pub const FRAG_NONE: u8 = 0x00;
/// Fragmentation sub-field: the first block of a fragmented transmission.
pub const FRAG_FIRST: u8 = 0x01;
/// Fragmentation sub-field: a later block of a fragmented transmission.
pub const FRAG_SUBSEQUENT: u8 = 0x02;
/// Reserved fragmentation sub-field value (R22 Table 2-22).
pub const FRAG_RESERVED: u8 = 0x03;

/// Reads the fields of a frame front to back.
struct Reader<'data> {
    /// The bytes not read yet.
    rest: &'data [u8],
}

impl<'data> Reader<'data> {
    /// The next byte, `None` when the frame is shorter.
    const fn byte(&mut self) -> Option<u8> {
        let (&byte, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(byte)
    }

    /// A reader of `data`.
    const fn new(data: &'data [u8]) -> Self { Self { rest: data } }

    /// The next little-endian 16-bit field, `None` when the frame is
    /// truncated.
    const fn u16(&mut self) -> Option<u16> {
        let (&head, rest) = self.rest.split_first_chunk::<2>()?;
        self.rest = rest;
        Some(u16::from_le_bytes(head))
    }
}

/// Writes the fields of a frame front to back, never past the end of its
/// buffer.
struct Writer<'buf> {
    /// The buffer the frame goes to.
    buf: &'buf mut [u8],
    /// The bytes written so far.
    len: usize,
}

impl<'buf> Writer<'buf> {
    /// Write `byte`, `None` when the buffer is full.
    const fn byte(&mut self, byte: u8) -> Option<()> { self.put(&[byte]) }

    /// A writer at the start of `buf`.
    const fn new(buf: &'buf mut [u8]) -> Self { Self { buf, len: 0 } }

    /// Write `bytes`, `None` when they do not fit.
    const fn put(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.len.checked_add(bytes.len())?;
        self.buf.get_mut(self.len..end)?.copy_from_slice(bytes);
        self.len = end;
        Some(())
    }

    /// Write `value` little-endian, `None` when it does not fit.
    const fn u16(&mut self, value: u16) -> Option<()> { self.put(&value.to_le_bytes()) }
}

// ── Frame types (2 bits) ────────────────────────────────────────

/// APS frame types (Zigbee spec Table 2-20).
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApsFrameType {
    /// Data frame — carries application data.
    Data     = 0x00,
    /// APS command frame — carries APS commands (key transport, etc.).
    Command  = 0x01,
    /// Acknowledgement frame.
    Ack      = 0x02,
    /// Inter-PAN frame (Zigbee 3.0 touchlink).
    InterPan = 0x03,
}

impl ApsFrameType {
    /// The frame type with the 2-bit code `value`, if it is one.
    #[inline]
    #[must_use = "the code is only decoded"]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Data),
            0x01 => Some(Self::Command),
            0x02 => Some(Self::Ack),
            0x03 => Some(Self::InterPan),
            _ => None,
        }
    }
}

const impl From<ApsFrameType> for u8 {
    /// The 2-bit frame type field on the wire.
    #[inline]
    fn from(frame_type: ApsFrameType) -> Self {
        match frame_type {
            ApsFrameType::Data => 0x00,
            ApsFrameType::Command => 0x01,
            ApsFrameType::Ack => 0x02,
            ApsFrameType::InterPan => 0x03,
        }
    }
}

// ── Delivery modes (2 bits) ─────────────────────────────────────

/// APS delivery modes (Zigbee spec Table 2-21).
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApsDeliveryMode {
    /// Normal unicast delivery.
    Unicast   = 0x00,
    /// Indirect delivery (via binding table on coordinator).
    Indirect  = 0x01,
    /// Broadcast delivery.
    Broadcast = 0x02,
    /// Group delivery (multicast).
    Group     = 0x03,
}

impl ApsDeliveryMode {
    /// The delivery mode with the 2-bit code `value`, if it is one.
    #[inline]
    #[must_use = "the code is only decoded"]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Unicast),
            0x01 => Some(Self::Indirect),
            0x02 => Some(Self::Broadcast),
            0x03 => Some(Self::Group),
            _ => None,
        }
    }
}

const impl From<ApsDeliveryMode> for u8 {
    /// The 2-bit delivery mode field on the wire.
    #[inline]
    fn from(mode: ApsDeliveryMode) -> Self {
        match mode {
            ApsDeliveryMode::Unicast => 0x00,
            ApsDeliveryMode::Indirect => 0x01,
            ApsDeliveryMode::Broadcast => 0x02,
            ApsDeliveryMode::Group => 0x03,
        }
    }
}

// ── APS Frame Control (1 byte) ──────────────────────────────────

/// APS frame control field (8 bits, Zigbee spec Figure 2-4).
///
/// Bit layout:
/// - Bits 0-1: Frame Type
/// - Bits 2-3: Delivery Mode
/// - Bit 4:    Ack Format (0 = data frame ack, 1 = APS command ack)
/// - Bit 5:    Security (APS-level encryption enabled)
/// - Bit 6:    Ack Request
/// - Bit 7:    Extended Header Present
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApsFrameControl {
    /// The field as it is on the air, reserved bits clear.
    bits: u8,
}

impl ApsFrameControl {
    /// The acknowledgement format bit.
    const ACK_FORMAT: u8 = 1 << 4_u32;
    /// The acknowledgement request bit.
    const ACK_REQUEST: u8 = 1 << 6_u32;
    /// The delivery mode (bits 2-3) sub-field: shift and mask.
    const DELIVERY_MODE: (u32, u8) = (2, 0x03);
    /// The extended header present bit.
    const EXTENDED_HEADER: u8 = 1 << 7_u32;
    /// The frame type (bits 0-1) sub-field: shift and mask.
    const FRAME_TYPE: (u32, u8) = (0, 0x03);
    /// The bits the specification defines.
    const KNOWN: u8 = 0xFF;
    /// The security bit.
    const SECURITY: u8 = 1 << 5_u32;

    /// Whether the acknowledgement format bit is set.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn ack_format(self) -> bool { self.bits & Self::ACK_FORMAT != 0 }

    /// Whether the acknowledgement request bit is set.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn ack_request(self) -> bool { self.bits & Self::ACK_REQUEST != 0 }

    /// The delivery mode (bits 2-3) sub-field.
    #[inline]
    #[must_use = "the sub-field is only read"]
    pub const fn delivery_mode(self) -> u8 { self.sub_field(Self::DELIVERY_MODE) }

    /// Whether the extended header present bit is set.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn extended_header(self) -> bool { self.bits & Self::EXTENDED_HEADER != 0 }

    /// The frame type (bits 0-1) sub-field.
    #[inline]
    #[must_use = "the sub-field is only read"]
    pub const fn frame_type(self) -> u8 { self.sub_field(Self::FRAME_TYPE) }

    /// A frame control with every sub-field zero.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn new() -> Self { Self { bits: 0 } }

    /// Decode the frame control field; reserved bits are dropped.
    #[inline]
    #[must_use = "the frame control says how the rest of the header reads"]
    pub const fn parse(raw: u8) -> Self { Self { bits: raw & Self::KNOWN } }

    /// Whether the security bit is set.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn security(self) -> bool { self.bits & Self::SECURITY != 0 }

    /// Encode the frame control field.
    #[inline]
    #[must_use = "the encoded field is to be written to the frame"]
    pub const fn serialize(&self) -> u8 { self.bits }

    /// The sub-field at `(shift, mask)`.
    const fn sub_field(self, (shift, mask): (u32, u8)) -> u8 { (self.bits >> shift) & mask }

    /// The same, with the acknowledgement format bit set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_ack_format(self, on: bool) -> Self { self.with_flag(Self::ACK_FORMAT, on) }

    /// The same, with the acknowledgement request bit set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_ack_request(self, on: bool) -> Self { self.with_flag(Self::ACK_REQUEST, on) }

    /// The same, with the delivery mode (bits 2-3) sub-field set to the low
    /// bits of `value`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_delivery_mode(self, value: u8) -> Self { self.with_sub_field(Self::DELIVERY_MODE, value) }

    /// The same, with the extended header present bit set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_extended_header(self, on: bool) -> Self { self.with_flag(Self::EXTENDED_HEADER, on) }

    /// The same, with the bit `flag` set to `on`.
    const fn with_flag(self, flag: u8, on: bool) -> Self {
        Self { bits: if on { self.bits | flag } else { self.bits & !flag } }
    }

    /// The same, with the frame type (bits 0-1) sub-field set to the low bits
    /// of `value`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_frame_type(self, value: u8) -> Self { self.with_sub_field(Self::FRAME_TYPE, value) }

    /// The same, with the security bit set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_security(self, on: bool) -> Self { self.with_flag(Self::SECURITY, on) }

    /// The same, with the sub-field at `(shift, mask)` set to the low bits of
    /// `value`.
    const fn with_sub_field(self, (shift, mask): (u32, u8), value: u8) -> Self {
        let field = (value & mask) << shift;
        Self { bits: (self.bits & !(mask << shift)) | field }
    }
}

// ── APS Extended Header ─────────────────────────────────────────

/// APS extended header sub-frame (Zigbee spec 2.2.5.1.8).
///
/// Present when the Extended Header bit is set in the frame control.
/// Used for fragmentation.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct ApsExtendedHeader {
    /// Ack bitfield — present only in a fragmented APS *acknowledgement*
    /// (R22 §2.2.5.1.8). Data-frame fragments never carry it; it is ignored
    /// when serialising any other frame type.
    pub ack_bitfield:  Option<u8>,
    /// Block number (fragment index), present when fragmentation != 0.
    pub block_number:  u8,
    /// Extended frame control.
    ///
    /// Bits 0-1: Fragmentation (0=none, 1=first fragment, 2=subsequent).
    pub fragmentation: u8,
}

impl ApsExtendedHeader {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(ack_bitfield: Option<u8>, block_number: u8, fragmentation: u8) -> Self {
        Self { ack_bitfield, block_number, fragmentation }
    }

    /// Read the extended header of a frame of type `frame_type`, `None` when
    /// it is truncated or names the reserved fragmentation value.
    const fn read(reader: &mut Reader<'_>, frame_type: ApsFrameType) -> Option<Self> {
        let fragmentation = reader.byte()? & 0x03;
        // R22 §2.2.5.1.8 / Table 2-22: 0b11 is reserved; frames whose
        // parameters fall outside the fragmentation protocol are rejected
        // (§2.2.8.4.5.1).
        if fragmentation == FRAG_RESERVED {
            return None;
        }
        if fragmentation == FRAG_NONE {
            return Some(Self { ack_bitfield: None, block_number: 0, fragmentation });
        }
        let block_number = reader.byte()?;
        // R22 §2.2.5.1.8: the ACK bitfield is present *only* when the frame
        // type is an acknowledgement and the transmission is fragmented. A
        // data frame's extended header is the extended frame control plus the
        // block number — never a bitfield.
        let ack_bitfield = if frame_type == ApsFrameType::Ack { Some(reader.byte()?) } else { None };
        Some(Self { ack_bitfield, block_number, fragmentation })
    }

    /// Write the extended header of a frame whose frame control is
    /// `frame_control`, `None` when it does not fit.
    const fn write(self, writer: &mut Writer<'_>, frame_control: ApsFrameControl) -> Option<()> {
        writer.byte(self.fragmentation & 0x03)?;
        if self.fragmentation == FRAG_NONE {
            return Some(());
        }
        writer.byte(self.block_number)?;
        // R22 §2.2.5.1.8: the ACK bitfield is serialised only in a fragmented
        // APS acknowledgement, where it is mandatory.
        if frame_control.frame_type() == u8::from(ApsFrameType::Ack) {
            writer.byte(self.ack_bitfield.unwrap_or(0))?;
        }
        Some(())
    }
}

// ── APS Header ──────────────────────────────────────────────────

/// Complete APS header (Zigbee spec 2.2.5.1).
///
/// Field presence depends on frame type and delivery mode:
/// - `dst_endpoint`: present for Unicast/Broadcast data & ack frames
/// - `group_address`: present for Group delivery mode
/// - `cluster_id`: present for Data and Ack frames
/// - `profile_id`: present for Data and Ack frames
/// - `src_endpoint`: present for Data, Ack, and Command frames
/// - `aps_counter`: always present
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ApsHeader {
    /// APS counter (sequence number).
    pub aps_counter:     u8,
    /// Cluster identifier.
    pub cluster_id:      Option<u16>,
    /// Destination endpoint (0x00 = ZDO, 0x01-0xF0 = app, 0xFF = broadcast).
    pub dst_endpoint:    Option<u8>,
    /// Extended header (fragmentation).
    pub extended_header: Option<ApsExtendedHeader>,
    /// Frame control.
    pub frame_control:   ApsFrameControl,
    /// Group address (for group delivery mode).
    pub group_address:   Option<u16>,
    /// Profile identifier.
    pub profile_id:      Option<u16>,
    /// Source endpoint.
    pub src_endpoint:    Option<u8>,
}

impl ApsHeader {
    /// Build it from `frame_control`, `aps_counter`; every other field takes
    /// its default.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(frame_control: ApsFrameControl, aps_counter: u8) -> Self {
        Self {
            frame_control,
            aps_counter,
            cluster_id: None,
            dst_endpoint: None,
            extended_header: None,
            group_address: None,
            profile_id: None,
            src_endpoint: None,
        }
    }

    /// Parse an APS header from raw bytes. Returns (header, `bytes_consumed`).
    #[inline]
    #[must_use = "the header is only parsed"]
    pub const fn parse(data: &[u8]) -> Option<(Self, usize)> {
        let mut reader = Reader::new(data);
        let frame_control = ApsFrameControl::parse(reader.byte()?);
        let frame_type = ApsFrameType::from_u8(frame_control.frame_type())?;
        let delivery_mode = ApsDeliveryMode::from_u8(frame_control.delivery_mode())?;

        // R22 §2.2.5.1.1.5: the acknowledgement-format sub-field says whether
        // an ACK carries the addressing fields. An ACK for an APS *command*
        // frame sets it, and then the destination endpoint, cluster
        // identifier, profile identifier and source endpoint are all absent —
        // such an ACK is only a frame control byte and an APS counter.
        let addressed = match frame_type {
            ApsFrameType::Data => true,
            ApsFrameType::Ack => !frame_control.ack_format(),
            ApsFrameType::Command | ApsFrameType::InterPan => false,
        };

        // Destination endpoint: present for unicast/broadcast data and ack
        // frames.
        let dst_endpoint = match delivery_mode {
            ApsDeliveryMode::Unicast | ApsDeliveryMode::Broadcast if addressed => Some(reader.byte()?),
            ApsDeliveryMode::Unicast
            | ApsDeliveryMode::Broadcast
            | ApsDeliveryMode::Indirect
            | ApsDeliveryMode::Group => None,
        };
        // Group address: present for group delivery mode.
        let group_address = if delivery_mode == ApsDeliveryMode::Group { Some(reader.u16()?) } else { None };
        // Cluster and profile identifiers: present for data and addressed ack
        // frames.
        let cluster_id = if addressed { Some(reader.u16()?) } else { None };
        let profile_id = if addressed { Some(reader.u16()?) } else { None };
        // Source endpoint: present for Data and addressed Ack frames only.
        // Per Zigbee spec §2.2.5.1, Command frames (frame_type=1) do NOT have
        // endpoints, and neither does an ACK for a command frame.
        let src_endpoint = if addressed { Some(reader.byte()?) } else { None };
        // APS counter: always present.
        let aps_counter = reader.byte()?;
        // Extended header (fragmentation).
        let extended_header = if frame_control.extended_header() {
            Some(ApsExtendedHeader::read(&mut reader, frame_type)?)
        } else {
            None
        };

        Some((
            Self {
                aps_counter,
                cluster_id,
                dst_endpoint,
                extended_header,
                frame_control,
                group_address,
                profile_id,
                src_endpoint,
            },
            data.len().saturating_sub(reader.rest.len()),
        ))
    }

    /// Serialize the APS header into a buffer. Returns bytes written, 0 when
    /// `buf` is too short for the header.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut writer = Writer::new(buf);
        self.write(&mut writer).map_or(0, |()| writer.len)
    }

    /// The same, with `cluster_id` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_cluster_id(mut self, value: Option<u16>) -> Self {
        self.cluster_id = value;
        self
    }

    /// The same, with `dst_endpoint` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_dst_endpoint(mut self, value: Option<u8>) -> Self {
        self.dst_endpoint = value;
        self
    }

    /// The same, with `extended_header` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_extended_header(mut self, value: Option<ApsExtendedHeader>) -> Self {
        self.extended_header = value;
        self
    }

    /// The same, with `group_address` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_group_address(mut self, value: Option<u16>) -> Self {
        self.group_address = value;
        self
    }

    /// The same, with `profile_id` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_profile_id(mut self, value: Option<u16>) -> Self {
        self.profile_id = value;
        self
    }

    /// The same, with `src_endpoint` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_src_endpoint(mut self, value: Option<u8>) -> Self {
        self.src_endpoint = value;
        self
    }

    /// Write the header, `None` when it does not fit.
    const fn write(&self, writer: &mut Writer<'_>) -> Option<()> {
        writer.byte(self.frame_control.serialize())?;
        if let Some(endpoint) = self.dst_endpoint {
            writer.byte(endpoint)?;
        }
        if let Some(group) = self.group_address {
            writer.u16(group)?;
        }
        if let Some(cluster) = self.cluster_id {
            writer.u16(cluster)?;
        }
        if let Some(profile) = self.profile_id {
            writer.u16(profile)?;
        }
        if let Some(endpoint) = self.src_endpoint {
            writer.byte(endpoint)?;
        }
        writer.byte(self.aps_counter)?;
        if let Some(ext) = self.extended_header {
            ext.write(writer, self.frame_control)?;
        }
        Some(())
    }
}

// ── APS Command IDs (Zigbee spec Table 4-9) ────────────────────

/// APS command identifiers (carried in APS command frames).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApsCommandId {
    /// Transport-Key.
    TransportKey = 0x05,
    /// Update-Device.
    UpdateDevice = 0x06,
    /// Remove-Device.
    RemoveDevice = 0x07,
    /// Request-Key.
    RequestKey   = 0x08,
    /// Switch-Key.
    SwitchKey    = 0x09,
    /// Tunnel command (for transporting frames across the network).
    Tunnel       = 0x0E,
    /// Verify-Key.
    VerifyKey    = 0x0F,
    /// Confirm-Key.
    ConfirmKey   = 0x10,
}

impl ApsCommandId {
    /// The command identifier with the code `value`, if it is one.
    #[inline]
    #[must_use = "the code is only decoded"]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x05 => Some(Self::TransportKey),
            0x06 => Some(Self::UpdateDevice),
            0x07 => Some(Self::RemoveDevice),
            0x08 => Some(Self::RequestKey),
            0x09 => Some(Self::SwitchKey),
            0x0E => Some(Self::Tunnel),
            0x0F => Some(Self::VerifyKey),
            0x10 => Some(Self::ConfirmKey),
            _ => None,
        }
    }
}

impl From<ApsCommandId> for u8 {
    /// The command identifier octet on the wire.
    #[inline]
    fn from(command: ApsCommandId) -> Self {
        match command {
            ApsCommandId::TransportKey => 0x05,
            ApsCommandId::UpdateDevice => 0x06,
            ApsCommandId::RemoveDevice => 0x07,
            ApsCommandId::RequestKey => 0x08,
            ApsCommandId::SwitchKey => 0x09,
            ApsCommandId::Tunnel => 0x0E,
            ApsCommandId::VerifyKey => 0x0F,
            ApsCommandId::ConfirmKey => 0x10,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ApsDeliveryMode,
        ApsExtendedHeader,
        ApsFrameControl,
        ApsFrameType,
        ApsHeader,
        FRAG_FIRST,
        FRAG_RESERVED,
        FRAG_SUBSEQUENT,
    };

    // ── Fragmentation interop vectors (R22 §2.2.5.1.8) ──────────────
    //
    // Generated with scapy 2.7.0 `ZigbeeAppDataPayload` (field layout taken
    // from the Wireshark `zbee_aps` dissector): unicast, ZCL HA profile
    // 0x0104, cluster 0x0019, endpoints 1 → 1, APS counter 0x42.

    /// First block of a 3-block transmission: ext FC 0x01 + block count,
    /// then payload. No ACK bitfield.
    const FIRST_FRAGMENT: [u8; 14] =
        [0xC0, 0x01, 0x19, 0x00, 0x04, 0x01, 0x01, 0x42, 0x01, 0x03, 0x01, 0x02, 0x03, 0x04];
    /// Second block (block number 1): ext FC 0x02 + block number.
    const SUBSEQUENT_FRAGMENT: [u8; 12] = [0xC0, 0x01, 0x19, 0x00, 0x04, 0x01, 0x01, 0x42, 0x02, 0x01, 0x05, 0x06];
    /// Fragment ACK for the window starting at block 0, all bits set.
    const FRAGMENT_ACK: [u8; 11] = [0x82, 0x01, 0x19, 0x00, 0x04, 0x01, 0x01, 0x42, 0x01, 0x00, 0xFF];

    /// R22 §2.2.5.1.1.5: an ACK for an APS command frame sets the
    /// acknowledgement-format sub-field and carries no addressing fields, so
    /// the whole frame is one frame-control byte plus the APS counter.
    #[test]
    fn a_command_format_ack_is_only_frame_control_and_counter() {
        let header = ApsHeader {
            frame_control: ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Ack))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
                .with_ack_format(true),
            aps_counter: 0x5A,
            ..ApsHeader::default()
        };

        let mut buf = [0_u8; 8];
        let len = header.serialize(&mut buf);
        assert_eq!(buf.get(..len), Some(&[0x12, 0x5A][..]));

        let (parsed, consumed) = assert_some!(ApsHeader::parse(assert_some!(buf.get(..len))), "command ACK must parse");
        assert_eq!(consumed, len);
        assert!(parsed.frame_control.ack_format());
        assert_eq!(parsed.aps_counter, 0x5A);
        assert_eq!(parsed.dst_endpoint, None);
        assert_eq!(parsed.src_endpoint, None);
        assert_eq!(parsed.cluster_id, None);
        assert_eq!(parsed.profile_id, None);
    }

    /// A data-frame ACK keeps the addressing fields it echoes.
    #[test]
    fn a_data_format_ack_still_carries_its_addressing_fields() {
        let header = ApsHeader {
            frame_control: ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Ack))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast)),
            dst_endpoint: Some(0x01),
            cluster_id: Some(0x0006),
            profile_id: Some(0x0104),
            src_endpoint: Some(0x01),
            aps_counter: 0x5A,
            ..ApsHeader::default()
        };

        let mut buf = [0_u8; 16];
        let len = header.serialize(&mut buf);
        let (parsed, consumed) = assert_some!(ApsHeader::parse(assert_some!(buf.get(..len))), "data ACK must parse");
        assert_eq!(consumed, len);
        assert!(!parsed.frame_control.ack_format());
        assert_eq!(parsed.dst_endpoint, Some(0x01));
        assert_eq!(parsed.src_endpoint, Some(0x01));
        assert_eq!(parsed.cluster_id, Some(0x0006));
        assert_eq!(parsed.profile_id, Some(0x0104));
        assert_eq!(parsed.aps_counter, 0x5A);
    }

    /// Golden vector: the secured command-format APS acknowledgement a `ZiGate`
    /// v3.23 Trust Center returns for our Verify-Key.
    ///
    /// Taken from `zigbee-join.pcap` frame 464 (capture 2026-08-09), the NWK
    /// payload of the coordinator's answer to the Verify-Key in frame 462.
    /// Capture-derived facts asserted here:
    ///
    /// - frame control is `0x32` — Ack frame type, unicast delivery,
    ///   `ack_format = 1`, `security = 1`;
    /// - the APS counter follows the frame control **immediately**, with no
    ///   destination endpoint, cluster identifier, profile identifier or source
    ///   endpoint in between; and
    /// - the whole APS frame is 11 octets: 2 header + 5 auxiliary security
    ///   header (data key, no extended nonce) + 4 MIC, leaving a zero-length
    ///   encrypted payload.
    ///
    /// The auxiliary-header and MIC octets below are representative values of
    /// that structure (the capture's copy is NWK-encrypted), which is why this
    /// test asserts only header framing. `zigbee_aps::apsde` covers the
    /// authenticated decryption of the same layout end to end.
    ///
    /// Before the acknowledgement-format fix this parsed as a *data* ACK and
    /// consumed the auxiliary security header as endpoint/cluster/profile
    /// fields, so the ACK never matched the Verify-Key that caused it.
    #[test]
    fn the_zigate_secured_command_ack_parses_as_header_and_counter_only() {
        const ZIGATE_COMMAND_ACK: [u8; 11] = [
            0x32, // Ack, unicast, ack_format = 1, security = 1
            0x9A, // APS counter — echoes the Verify-Key's counter
            0x00, // aux security control: data key, OTA level 0, no ext nonce
            0x2B, 0x03, 0x00, 0x00, // aux frame counter (LE)
            0xC3, 0x4D, 0xB8, 0xAD, // MIC-32 over a zero-length payload
        ];

        let (parsed, consumed) =
            assert_some!(ApsHeader::parse(&ZIGATE_COMMAND_ACK), "the ZiGate command ACK must parse");

        assert_eq!(consumed, 2, "a command-format ACK header is exactly frame control plus APS counter");
        assert_eq!(parsed.frame_control.frame_type(), u8::from(ApsFrameType::Ack));
        assert_eq!(parsed.frame_control.delivery_mode(), u8::from(ApsDeliveryMode::Unicast));
        assert!(parsed.frame_control.ack_format());
        assert!(parsed.frame_control.security(), "the Trust Center secures its acknowledgement at the APS layer");
        assert_eq!(parsed.aps_counter, 0x9A);
        assert_eq!(parsed.dst_endpoint, None);
        assert_eq!(parsed.src_endpoint, None);
        assert_eq!(parsed.cluster_id, None);
        assert_eq!(parsed.profile_id, None);

        // Everything after the header is the auxiliary security header and the
        // MIC — 9 octets, so the encrypted payload is empty.
        assert_eq!(ZIGATE_COMMAND_ACK.len().checked_sub(consumed), Some(9));

        // The same header serialises back to the captured octets.
        let mut buf = [0_u8; 8];
        let len = parsed.serialize(&mut buf);
        assert_eq!(buf.get(..len), ZIGATE_COMMAND_ACK.get(..2));
    }

    /// An APS *command* frame is unaffected by the acknowledgement-format
    /// sub-field: it never carries endpoints or cluster/profile identifiers,
    /// whatever bit 4 happens to hold.
    #[test]
    fn an_aps_command_frame_never_carries_addressing_fields() {
        for raw_fc in [0x21_u8, 0x31_u8] {
            let frame = [raw_fc, 0x07, 0xAA, 0xBB];
            let (parsed, consumed) = assert_some!(ApsHeader::parse(&frame), "command frame must parse");
            assert_eq!(consumed, 2, "fc=0x{raw_fc:02X}");
            assert_eq!(parsed.aps_counter, 0x07);
            assert_eq!(parsed.dst_endpoint, None);
            assert_eq!(parsed.src_endpoint, None);
            assert_eq!(parsed.cluster_id, None);
            assert_eq!(parsed.profile_id, None);
        }
    }

    fn data_fragment_header(fragmentation: u8, block_number: u8) -> ApsHeader {
        ApsHeader {
            frame_control:   ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Data))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
                .with_ack_request(true)
                .with_extended_header(true),
            dst_endpoint:    Some(0x01),
            group_address:   None,
            cluster_id:      Some(0x0019),
            profile_id:      Some(0x0104),
            src_endpoint:    Some(0x01),
            aps_counter:     0x42,
            extended_header: Some(ApsExtendedHeader { fragmentation, block_number, ack_bitfield: None }),
        }
    }

    #[test]
    fn first_data_fragment_has_no_ack_bitfield() {
        let (parsed, consumed) = assert_some!(ApsHeader::parse(&FIRST_FRAGMENT));
        assert_eq!(consumed, 10, "header ends after the block number");
        let ext = assert_some!(parsed.extended_header);
        assert_eq!(ext.fragmentation, FRAG_FIRST);
        assert_eq!(ext.block_number, 3, "first block carries the block count");
        assert_eq!(ext.ack_bitfield, None);
        assert_eq!(FIRST_FRAGMENT.get(consumed..), Some(&[0x01, 0x02, 0x03, 0x04][..]));

        let mut buf = [0_u8; 16];
        let len = data_fragment_header(FRAG_FIRST, 3).serialize(&mut buf);
        assert_eq!(buf.get(..len), FIRST_FRAGMENT.get(..10));
    }

    #[test]
    fn a_stray_ack_bitfield_is_never_serialised_into_a_data_fragment() {
        let mut header = data_fragment_header(FRAG_FIRST, 3);
        assert_some!(header.extended_header.as_mut()).ack_bitfield = Some(0);
        let mut buf = [0_u8; 16];
        let len = header.serialize(&mut buf);
        assert_eq!(buf.get(..len), FIRST_FRAGMENT.get(..10));
    }

    #[test]
    fn subsequent_data_fragment_round_trips() {
        let (parsed, consumed) = assert_some!(ApsHeader::parse(&SUBSEQUENT_FRAGMENT));
        assert_eq!(consumed, 10);
        let ext = assert_some!(parsed.extended_header);
        assert_eq!(ext.fragmentation, FRAG_SUBSEQUENT);
        assert_eq!(ext.block_number, 1);
        assert_eq!(ext.ack_bitfield, None);

        let mut buf = [0_u8; 16];
        let len = data_fragment_header(FRAG_SUBSEQUENT, 1).serialize(&mut buf);
        assert_eq!(buf.get(..len), SUBSEQUENT_FRAGMENT.get(..10));
    }

    #[test]
    fn fragment_ack_carries_block_number_and_bitfield() {
        let (parsed, consumed) = assert_some!(ApsHeader::parse(&FRAGMENT_ACK));
        assert_eq!(consumed, FRAGMENT_ACK.len());
        assert_eq!(parsed.frame_control.frame_type(), u8::from(ApsFrameType::Ack));
        let ext = assert_some!(parsed.extended_header);
        assert_eq!(ext.fragmentation, FRAG_FIRST);
        assert_eq!(ext.block_number, 0);
        assert_eq!(ext.ack_bitfield, Some(0xFF));

        let mut buf = [0_u8; 16];
        let len = parsed.serialize(&mut buf);
        assert_eq!(buf.get(..len), Some(&FRAGMENT_ACK[..]));
    }

    #[test]
    fn fragment_ack_without_bitfield_and_reserved_fragmentation_are_rejected() {
        assert!(ApsHeader::parse(assert_some!(FRAGMENT_ACK.split_last()).1).is_none());
        let mut reserved = SUBSEQUENT_FRAGMENT;
        *assert_some!(reserved.get_mut(8)) = FRAG_RESERVED;
        assert!(ApsHeader::parse(&reserved).is_none());
    }
}
