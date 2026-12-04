//! NWK frame construction and parsing.
//!
//! Implements NWK frame header encoding/decoding per Zigbee PRO R22 spec
//! Chapter 3.3. Handles both data frames and command frames.

use heapless::Vec;
use zigbee_types::{IeeeAddress, PanId, ShortAddress};

/// `nwkcProtocolVersion` (R22 Table 3-57): every Zigbee PRO NWK frame
/// carries 2.
pub const NWKC_PROTOCOL_VERSION: u8 = 0x02;

/// The most relays a source route subframe this stack handles names.
const MAX_SOURCE_ROUTE_RELAYS: usize = 16;

/// Entry count carried by the 5-bit entry-count sub-field (R22 Figure 3-22).
pub const MAX_LINK_STATUS_ENTRIES: usize = 31;

/// Link status entries this stack places in a single command frame.
///
/// One entry is three octets, so 16 entries occupy 49 payload octets. With the
/// NWK header (8 octets plus the mandatory source IEEE address), the security
/// auxiliary header and the MIC, that stays inside a 127-octet MAC frame with
/// room to spare. A neighbor table with more router neighbors than this is
/// fragmented across several frames (R22 §3.4.8.3.2).
pub const LINK_STATUS_ENTRIES_PER_FRAME: usize = 16;

/// Command options bit 5 — first frame of the sender's link status.
pub const LINK_STATUS_FIRST_FRAME: u8 = 0x20;
/// Command options bit 6 — last frame of the sender's link status.
pub const LINK_STATUS_LAST_FRAME: u8 = 0x40;
/// Command options bits 0-4 — entry count.
pub const LINK_STATUS_COUNT_MASK: u8 = 0x1F;

// ── Network Report / Network Update (R22 §3.4.9, §3.4.10) ───────

/// Command options bits 0-4 — report/update information record count.
pub const NWK_REPORT_COUNT_MASK: u8 = 0x1F;
/// Command options bits 5-7 — report/update command identifier.
pub const NWK_REPORT_ID_SHIFT: u8 = 5;
/// Report command identifier 0x00 — PAN identifier conflict (R22 Figure 3-26).
pub const NWK_REPORT_PAN_ID_CONFLICT: u8 = 0x00;
/// Update command identifier 0x00 — PAN identifier update (R22 Figure 3-30).
pub const NWK_UPDATE_PAN_ID_UPDATE: u8 = 0x00;
/// PAN identifiers this stack reports in one PAN ID conflict report.
pub const MAX_PAN_ID_CONFLICT_REPORT: usize = 8;

// ── End Device Timeout ──────────────────────────────────────────

/// Highest defined Requested Timeout Enumeration value (R22 Table 3-59).
pub const ED_TIMEOUT_ENUM_MAX: u8 = 14;
/// Timeout enumeration a device falls back to when no negotiation succeeded.
///
/// This is also the value a R22 parent applies to a child that never sent an
/// End Device Timeout Request, so it is the only safe recurring fallback.
pub const ED_TIMEOUT_ENUM_DEFAULT: u8 = 8;
/// Timeout enumeration requested on a fresh join or secured rejoin.
///
/// Enumeration 14 (16384 minutes ≈ 11 days) keeps a battery sensor in the
/// parent's child table across long sleep windows. A parent that refuses it
/// answers `INCORRECT_VALUE`, which walks the request back down towards
/// [`ED_TIMEOUT_ENUM_DEFAULT`].
pub const ED_TIMEOUT_ENUM_REQUESTED: u8 = ED_TIMEOUT_ENUM_MAX;

/// End Device Timeout Response status: the requested timeout was accepted.
pub const ED_TIMEOUT_STATUS_SUCCESS: u8 = 0x00;
/// End Device Timeout Response status: the requested timeout was refused.
pub const ED_TIMEOUT_STATUS_INCORRECT_VALUE: u8 = 0x01;

/// `nwkParentInformation` bit 0 — the parent supports MAC Data Poll keepalive.
pub const PARENT_INFO_MAC_DATA_POLL_KEEPALIVE: u8 = 0x01;
/// `nwkParentInformation` bit 1 — the parent supports End Device Timeout
/// Request keepalive.
pub const PARENT_INFO_ED_TIMEOUT_REQUEST_KEEPALIVE: u8 = 0x02;
/// Defined `nwkParentInformation` bits; every other bit is reserved.
pub const PARENT_INFO_MASK: u8 = PARENT_INFO_MAC_DATA_POLL_KEEPALIVE | PARENT_INFO_ED_TIMEOUT_REQUEST_KEEPALIVE;

/// Reads the fields of a frame front to back.
struct Reader<'data> {
    /// The bytes not read yet.
    rest: &'data [u8],
}

impl<'data> Reader<'data> {
    /// The next `N` bytes, `None` when the frame is shorter.
    const fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.rest.split_first_chunk::<N>()?;
        self.rest = rest;
        Some(*head)
    }

    /// The next byte, `None` when the frame is shorter.
    const fn byte(&mut self) -> Option<u8> {
        let (&byte, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(byte)
    }

    /// The next 64-bit IEEE address, `None` when the frame is truncated.
    const fn ieee(&mut self) -> Option<IeeeAddress> { self.array() }

    /// A reader of `data`.
    const fn new(data: &'data [u8]) -> Self { Self { rest: data } }

    /// The next short address, `None` when the frame is truncated.
    const fn short(&mut self) -> Option<ShortAddress> { self.u16().map(ShortAddress::new) }

    /// The next little-endian 16-bit field, `None` when the frame is
    /// truncated.
    const fn u16(&mut self) -> Option<u16> { self.array().map(u16::from_le_bytes) }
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

/// NWK frame types (2-bit field in Frame Control).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum NwkFrameType {
    /// A data frame.
    Data     = 0b00,
    /// A NWK command frame.
    Command  = 0b01,
    /// An inter-PAN frame.
    InterPan = 0b11,
}

impl From<NwkFrameType> for u8 {
    /// The 2-bit frame type field on the wire.
    #[inline]
    fn from(frame_type: NwkFrameType) -> Self {
        match frame_type {
            NwkFrameType::Data => 0b00,
            NwkFrameType::Command => 0b01,
            NwkFrameType::InterPan => 0b11,
        }
    }
}

/// NWK command frame identifiers (Table 3-42).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum NwkCommandId {
    /// Route Request.
    RouteRequest      = 0x01,
    /// Route Reply.
    RouteReply        = 0x02,
    /// Network Status.
    NetworkStatus     = 0x03,
    /// Leave.
    Leave             = 0x04,
    /// Route Record.
    RouteRecord       = 0x05,
    /// Rejoin Request.
    RejoinRequest     = 0x06,
    /// Rejoin Response.
    RejoinResponse    = 0x07,
    /// Link Status.
    LinkStatus        = 0x08,
    /// Network Report.
    NetworkReport     = 0x09,
    /// Network Update.
    NetworkUpdate     = 0x0A,
    /// End Device Timeout Request.
    EdTimeoutRequest  = 0x0B,
    /// End Device Timeout Response.
    EdTimeoutResponse = 0x0C,
    /// Link Power Delta.
    LinkPowerDelta    = 0x0D,
}

impl From<NwkCommandId> for u8 {
    /// The command identifier on the wire (Table 3-42).
    #[inline]
    fn from(id: NwkCommandId) -> Self {
        match id {
            NwkCommandId::RouteRequest => 0x01,
            NwkCommandId::RouteReply => 0x02,
            NwkCommandId::NetworkStatus => 0x03,
            NwkCommandId::Leave => 0x04,
            NwkCommandId::RouteRecord => 0x05,
            NwkCommandId::RejoinRequest => 0x06,
            NwkCommandId::RejoinResponse => 0x07,
            NwkCommandId::LinkStatus => 0x08,
            NwkCommandId::NetworkReport => 0x09,
            NwkCommandId::NetworkUpdate => 0x0A,
            NwkCommandId::EdTimeoutRequest => 0x0B,
            NwkCommandId::EdTimeoutResponse => 0x0C,
            NwkCommandId::LinkPowerDelta => 0x0D,
        }
    }
}

impl NwkCommandId {
    /// Parse a command ID byte. Returns None for unknown IDs.
    #[inline]
    #[must_use = "an unknown identifier is to be dropped"]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x01 => Some(Self::RouteRequest),
            0x02 => Some(Self::RouteReply),
            0x03 => Some(Self::NetworkStatus),
            0x04 => Some(Self::Leave),
            0x05 => Some(Self::RouteRecord),
            0x06 => Some(Self::RejoinRequest),
            0x07 => Some(Self::RejoinResponse),
            0x08 => Some(Self::LinkStatus),
            0x09 => Some(Self::NetworkReport),
            0x0A => Some(Self::NetworkUpdate),
            0x0B => Some(Self::EdTimeoutRequest),
            0x0C => Some(Self::EdTimeoutResponse),
            0x0D => Some(Self::LinkPowerDelta),
            _ => None,
        }
    }
}

/// NWK frame control field (16 bits).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NwkFrameControl {
    /// The field as it is on the air, reserved bits clear.
    bits: u16,
}

impl NwkFrameControl {
    /// The Discover Route sub-field: bits 6-7.
    const DISCOVER_ROUTE: (u32, u16) = (6, 0x03);
    /// The destination IEEE address bit.
    const DST_IEEE_PRESENT: u16 = 1 << 11_u32;
    /// The end device initiator bit.
    const END_DEVICE_INITIATOR: u16 = 1 << 13_u32;
    /// The Frame Type sub-field: bits 0-1.
    const FRAME_TYPE: (u32, u16) = (0, 0x03);
    /// The bits R22 defines; the reserved bits 14-15 are dropped.
    const KNOWN: u16 = 0x3FFF;
    /// The multicast bit.
    const MULTICAST: u16 = 1 << 8_u32;
    /// The Protocol Version sub-field: bits 2-5.
    const PROTOCOL_VERSION: (u32, u16) = (2, 0x0F);
    /// The security bit.
    const SECURITY: u16 = 1 << 9_u32;
    /// The source route bit.
    const SOURCE_ROUTE: u16 = 1 << 10_u32;
    /// The source IEEE address bit.
    const SRC_IEEE_PRESENT: u16 = 1 << 12_u32;

    /// Discover Route sub-field (bits 6-7).
    #[inline]
    #[must_use = "the sub-field is only read"]
    pub const fn discover_route(self) -> u8 { self.sub_field(Self::DISCOVER_ROUTE) }

    /// Whether the header carries the destination IEEE address.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn dst_ieee_present(self) -> bool { self.bits & Self::DST_IEEE_PRESENT != 0 }

    /// Whether an end device initiated the frame.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn end_device_initiator(self) -> bool { self.bits & Self::END_DEVICE_INITIATOR != 0 }

    /// Frame Type sub-field (bits 0-1).
    #[inline]
    #[must_use = "the sub-field is only read"]
    pub const fn frame_type(self) -> u8 { self.sub_field(Self::FRAME_TYPE) }

    /// Whether the frame is a multicast.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn multicast(self) -> bool { self.bits & Self::MULTICAST != 0 }

    /// A frame control with every sub-field zero.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn new() -> Self { Self { bits: 0 } }

    /// Decode the 16-bit frame control field.
    #[inline]
    #[must_use = "the frame control says how the rest of the header reads"]
    pub const fn parse(raw: u16) -> Self { Self { bits: raw & Self::KNOWN } }

    /// Protocol Version sub-field (bits 2-5).
    #[inline]
    #[must_use = "the sub-field is only read"]
    pub const fn protocol_version(self) -> u8 { self.sub_field(Self::PROTOCOL_VERSION) }

    /// Whether the frame is NWK-secured.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn security(self) -> bool { self.bits & Self::SECURITY != 0 }

    /// Encode the 16-bit frame control field.
    #[inline]
    #[must_use = "the encoded field is to be written to the frame"]
    pub const fn serialize(&self) -> u16 { self.bits }

    /// Whether the header carries a source route.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn source_route(self) -> bool { self.bits & Self::SOURCE_ROUTE != 0 }

    /// Whether the header carries the source IEEE address.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn src_ieee_present(self) -> bool { self.bits & Self::SRC_IEEE_PRESENT != 0 }

    /// The sub-field at `(shift, mask)`.
    const fn sub_field(self, (shift, mask): (u32, u16)) -> u8 {
        let [low, _] = ((self.bits >> shift) & mask).to_le_bytes();
        low
    }

    /// The same, with the Discover Route sub-field set to the low bits of
    /// `value`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_discover_route(self, value: u8) -> Self { self.with_sub_field(Self::DISCOVER_ROUTE, value) }

    /// The same, with the flag `dst_ieee_present` set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_dst_ieee_present(self, on: bool) -> Self { self.with_flag(Self::DST_IEEE_PRESENT, on) }

    /// The same, with the flag `end_device_initiator` set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_end_device_initiator(self, on: bool) -> Self { self.with_flag(Self::END_DEVICE_INITIATOR, on) }

    /// The same, with the bit `flag` set to `on`.
    const fn with_flag(self, flag: u16, on: bool) -> Self {
        Self { bits: if on { self.bits | flag } else { self.bits & !flag } }
    }

    /// The same, with the Frame Type sub-field set to the low bits of `value`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_frame_type(self, value: u8) -> Self { self.with_sub_field(Self::FRAME_TYPE, value) }

    /// The same, with the flag `multicast` set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_multicast(self, on: bool) -> Self { self.with_flag(Self::MULTICAST, on) }

    /// The same, with the Protocol Version sub-field set to the low bits of
    /// `value`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_protocol_version(self, value: u8) -> Self { self.with_sub_field(Self::PROTOCOL_VERSION, value) }

    /// The same, with the flag `security` set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_security(self, on: bool) -> Self { self.with_flag(Self::SECURITY, on) }

    /// The same, with the flag `source_route` set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_source_route(self, on: bool) -> Self { self.with_flag(Self::SOURCE_ROUTE, on) }

    /// The same, with the flag `src_ieee_present` set to `on`.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn with_src_ieee_present(self, on: bool) -> Self { self.with_flag(Self::SRC_IEEE_PRESENT, on) }

    /// The same, with the sub-field at `(shift, mask)` set to the low bits of
    /// `value`.
    const fn with_sub_field(self, (shift, mask): (u32, u16), value: u8) -> Self {
        let field = (u16::from_le_bytes([value, 0]) & mask) << shift;
        Self { bits: (self.bits & !(mask << shift)) | field }
    }
}

/// NWK frame header.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NwkHeader {
    /// Destination short address.
    pub dst_addr:          ShortAddress,
    /// Optional destination IEEE address (when `dst_ieee_present`).
    pub dst_ieee:          Option<IeeeAddress>,
    /// Frame control field.
    pub frame_control:     NwkFrameControl,
    /// Multicast control (when multicast flag set).
    pub multicast_control: Option<u8>,
    /// Radius: the hops the frame may still travel.
    pub radius:            u8,
    /// Sequence number.
    pub seq_number:        u8,
    /// Source route subframe (when `source_route` flag set).
    pub source_route:      Option<SourceRoute>,
    /// Source short address.
    pub src_addr:          ShortAddress,
    /// Optional source IEEE address (when `src_ieee_present`).
    pub src_ieee:          Option<IeeeAddress>,
}

/// Source route subframe.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SourceRoute {
    /// The number of relays in `relay_list`.
    pub relay_count: u8,
    /// The index of the next relay in `relay_list`.
    pub relay_index: u8,
    /// The relays, from the destination's end of the route.
    pub relay_list:  Vec<ShortAddress, MAX_SOURCE_ROUTE_RELAYS>,
}

impl NwkHeader {
    /// Build it from `frame_control`, `dst_addr`, `src_addr`, `radius`,
    /// `seq_number`; every other field takes its default.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        frame_control: NwkFrameControl,
        dst_addr: ShortAddress,
        src_addr: ShortAddress,
        radius: u8,
        seq_number: u8,
    ) -> Self {
        Self {
            frame_control,
            dst_addr,
            src_addr,
            radius,
            seq_number,
            dst_ieee: None,
            multicast_control: None,
            source_route: None,
            src_ieee: None,
        }
    }

    /// Parse a NWK header from raw bytes. Returns `(header, bytes_consumed)`.
    #[inline]
    #[must_use = "a header that does not parse drops the frame"]
    pub fn parse(data: &[u8]) -> Option<(Self, usize)> {
        let mut reader = Reader::new(data);
        let frame_control = NwkFrameControl::parse(reader.u16()?);
        let dst_addr = reader.short()?;
        let src_addr = reader.short()?;
        let radius = reader.byte()?;
        let seq_number = reader.byte()?;
        // R22 §3.3.1.1.2: a frame carrying a protocol version other than
        // nwkcProtocolVersion (0x02) is not ours to interpret.
        if frame_control.protocol_version() != NWKC_PROTOCOL_VERSION {
            return None;
        }

        // Optional fields announced by the frame control must be present in
        // full. Skipping a truncated field would silently shift every later
        // offset and hand the upper layer a misaligned payload.
        let dst_ieee = if frame_control.dst_ieee_present() { Some(reader.ieee()?) } else { None };
        let src_ieee = if frame_control.src_ieee_present() { Some(reader.ieee()?) } else { None };
        let multicast_control = if frame_control.multicast() { Some(reader.byte()?) } else { None };
        let source_route = if frame_control.source_route() { Some(SourceRoute::read(&mut reader)?) } else { None };

        Some((
            Self {
                dst_addr,
                dst_ieee,
                frame_control,
                multicast_control,
                radius,
                seq_number,
                source_route,
                src_addr,
                src_ieee,
            },
            data.len().saturating_sub(reader.rest.len()),
        ))
    }

    /// Serialize the NWK header into a buffer. Returns bytes written, 0 when
    /// `buf` is too short for the header.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut writer = Writer::new(buf);
        self.write(&mut writer).map_or(0, |()| writer.len)
    }

    /// The same, with `dst_ieee` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_dst_ieee(mut self, value: Option<IeeeAddress>) -> Self {
        self.dst_ieee = value;
        self
    }

    /// The same, with `multicast_control` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_multicast_control(mut self, value: Option<u8>) -> Self {
        self.multicast_control = value;
        self
    }

    /// The same, with `source_route` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub fn with_source_route(mut self, value: Option<SourceRoute>) -> Self {
        self.source_route = value;
        self
    }

    /// The same, with `src_ieee` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_src_ieee(mut self, value: Option<IeeeAddress>) -> Self {
        self.src_ieee = value;
        self
    }

    /// Write the header, `None` when it does not fit.
    fn write(&self, writer: &mut Writer<'_>) -> Option<()> {
        writer.u16(self.frame_control.serialize())?;
        writer.u16(self.dst_addr.get())?;
        writer.u16(self.src_addr.get())?;
        writer.byte(self.radius)?;
        writer.byte(self.seq_number)?;
        if let Some(ieee) = self.dst_ieee {
            writer.put(&ieee)?;
        }
        if let Some(ieee) = self.src_ieee {
            writer.put(&ieee)?;
        }
        if let Some(control) = self.multicast_control {
            writer.byte(control)?;
        }
        if let Some(route) = self.source_route.as_ref() {
            writer.byte(route.relay_count)?;
            writer.byte(route.relay_index)?;
            for relay in &route.relay_list {
                writer.u16(relay.get())?;
            }
        }
        Some(())
    }
}

impl SourceRoute {
    /// Read a source route subframe, `None` when it is truncated or
    /// inconsistent.
    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let relay_count = reader.byte()?;
        let relay_index = reader.byte()?;
        // An empty relay list (count 0, index 0) is sent by some
        // coordinators (Telink zb_sdk sample gateway) for a destination
        // one hop away; it is a direct delivery and is accepted.
        let empty = relay_count == 0 && relay_index == 0;
        if (!empty && relay_index >= relay_count) || usize::from(relay_count) > MAX_SOURCE_ROUTE_RELAYS {
            return None;
        }
        let mut relay_list = Vec::new();
        for _ in 0..relay_count {
            relay_list.push(reader.short()?).ok()?;
        }
        Some(Self { relay_count, relay_index, relay_list })
    }
}

/// Leave command (NWK command ID 0x04).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct LeaveCommand {
    /// Rejoin after leaving.
    pub rejoin:          bool,
    /// Remove the children too.
    pub remove_children: bool,
    /// `true` asks the receiver to leave; `false` indicates the sender left.
    pub request:         bool,
}

impl LeaveCommand {
    /// The rejoin bit of the command options.
    const REJOIN: u8 = 1 << 5_u32;
    /// The remove children bit of the command options.
    const REMOVE_CHILDREN: u8 = 1 << 7_u32;
    /// The request bit of the command options.
    const REQUEST: u8 = 1 << 6_u32;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(rejoin: bool, remove_children: bool, request: bool) -> Self {
        Self { rejoin, remove_children, request }
    }

    /// Parse a Leave payload (after the command ID byte).
    #[inline]
    #[must_use = "a Leave that does not parse is dropped"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let Some(&options) = data.first() else {
            return None;
        };
        Some(Self {
            rejoin:          options & Self::REJOIN != 0,
            remove_children: options & Self::REMOVE_CHILDREN != 0,
            request:         options & Self::REQUEST != 0,
        })
    }

    /// The command options octet.
    #[inline]
    #[must_use = "the options octet is to be written to the frame"]
    pub const fn serialize(&self) -> u8 {
        let mut cmd_opts = 0;
        if self.remove_children {
            cmd_opts |= Self::REMOVE_CHILDREN;
        }
        if self.request {
            cmd_opts |= Self::REQUEST;
        }
        if self.rejoin {
            cmd_opts |= Self::REJOIN;
        }
        cmd_opts
    }
}

/// Rejoin Request command (NWK command ID 0x06).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct RejoinRequest {
    /// The capability information of the rejoining device.
    pub capability_info: u8,
}

impl RejoinRequest {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(capability_info: u8) -> Self { Self { capability_info } }
}

/// Rejoin Response command (NWK command ID 0x07).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct RejoinResponse {
    /// The rejoin status.
    pub rejoin_status: u8,
    /// The short address the device is to use.
    pub short_address: ShortAddress,
}

impl RejoinResponse {
    /// Parse a Rejoin Response payload (after the command ID byte).
    #[inline]
    #[must_use = "a Rejoin Response that does not parse is dropped"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let Some(&[lo, hi, rejoin_status]) = data.first_chunk::<3>() else {
            return None;
        };
        Some(Self { rejoin_status, short_address: ShortAddress::new(u16::from_le_bytes([lo, hi])) })
    }
}

/// Route Request command (NWK command ID 0x01).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RouteRequest {
    /// Command options.
    pub command_options:  u8,
    /// The destination short address.
    pub dst_addr:         ShortAddress,
    /// The destination IEEE address, when carried.
    pub dst_ieee:         Option<IeeeAddress>,
    /// The path cost so far.
    pub path_cost:        u8,
    /// The route request identifier.
    pub route_request_id: u8,
}

impl RouteRequest {
    /// Command options bit 5: the payload carries the destination IEEE
    /// address (R22 §3.4.1.3.1).
    pub const OPTION_DST_IEEE: u8 = 1 << 5_u32;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        command_options: u8,
        dst_addr: ShortAddress,
        dst_ieee: Option<IeeeAddress>,
        path_cost: u8,
        route_request_id: u8,
    ) -> Self {
        Self { command_options, dst_addr, dst_ieee, path_cost, route_request_id }
    }

    /// Parse a Route Request from the payload (after command ID byte).
    #[inline]
    #[must_use = "a Route Request that does not parse is dropped"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(data);
        let command_options = reader.byte()?;
        let route_request_id = reader.byte()?;
        let dst_addr = reader.short()?;
        let path_cost = reader.byte()?;
        let dst_ieee = if command_options & Self::OPTION_DST_IEEE != 0 { Some(reader.ieee()?) } else { None };
        Some(Self { command_options, dst_addr, dst_ieee, path_cost, route_request_id })
    }

    /// Serialize to buffer. Returns bytes written, 0 when `buf` is too
    /// short.
    ///
    /// The destination IEEE address bit follows `dst_ieee`: R22 §3.4.1.3.1
    /// sets it "if, and only if" the address is present, so a caller cannot
    /// put a payload on air whose option byte disagrees with its length.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut writer = Writer::new(buf);
        self.write(&mut writer).map_or(0, |()| writer.len)
    }

    /// Write the payload, `None` when it does not fit.
    const fn write(&self, writer: &mut Writer<'_>) -> Option<()> {
        let ieee_option = if self.dst_ieee.is_some() { Self::OPTION_DST_IEEE } else { 0 };
        writer.byte((self.command_options & !Self::OPTION_DST_IEEE) | ieee_option)?;
        writer.byte(self.route_request_id)?;
        writer.u16(self.dst_addr.get())?;
        writer.byte(self.path_cost)?;
        if let Some(ieee) = self.dst_ieee {
            writer.put(&ieee)?;
        }
        Some(())
    }
}

/// Route Reply command (NWK command ID 0x02).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RouteReply {
    /// Command options.
    pub command_options:  u8,
    /// The originator of the Route Request.
    pub originator:       ShortAddress,
    /// The originator's IEEE address, when carried.
    pub originator_ieee:  Option<IeeeAddress>,
    /// The path cost.
    pub path_cost:        u8,
    /// The device that answered the Route Request.
    pub responder:        ShortAddress,
    /// The responder's IEEE address, when carried.
    pub responder_ieee:   Option<IeeeAddress>,
    /// The route request identifier.
    pub route_request_id: u8,
}

impl RouteReply {
    /// Command options bit 4: the payload carries the originator IEEE
    /// address (R22 §3.4.2.3.1).
    pub const OPTION_ORIGINATOR_IEEE: u8 = 1 << 4_u32;
    /// Command options bit 5: the payload carries the responder IEEE
    /// address (R22 §3.4.2.3.1).
    pub const OPTION_RESPONDER_IEEE: u8 = 1 << 5_u32;

    /// Parse a Route Reply from the payload (after command ID byte).
    #[inline]
    #[must_use = "a Route Reply that does not parse is dropped"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(data);
        let command_options = reader.byte()?;
        let route_request_id = reader.byte()?;
        let originator = reader.short()?;
        let responder = reader.short()?;
        let path_cost = reader.byte()?;
        let originator_ieee =
            if command_options & Self::OPTION_ORIGINATOR_IEEE != 0 { Some(reader.ieee()?) } else { None };
        let responder_ieee =
            if command_options & Self::OPTION_RESPONDER_IEEE != 0 { Some(reader.ieee()?) } else { None };
        Some(Self {
            command_options,
            originator,
            originator_ieee,
            path_cost,
            responder,
            responder_ieee,
            route_request_id,
        })
    }

    /// Serialize to buffer. Returns bytes written, 0 when `buf` is too
    /// short.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut writer = Writer::new(buf);
        self.write(&mut writer).map_or(0, |()| writer.len)
    }

    /// Write the payload, `None` when it does not fit.
    const fn write(&self, writer: &mut Writer<'_>) -> Option<()> {
        writer.byte(self.command_options)?;
        writer.byte(self.route_request_id)?;
        writer.u16(self.originator.get())?;
        writer.u16(self.responder.get())?;
        writer.byte(self.path_cost)?;
        if let Some(ieee) = self.originator_ieee {
            writer.put(&ieee)?;
        }
        if let Some(ieee) = self.responder_ieee {
            writer.put(&ieee)?;
        }
        Some(())
    }
}

/// Network Status command (NWK command ID 0x03).
///
/// Sent when a routing error occurs (e.g., relay failure, no route available).
/// See Zigbee R22 Table 3-51.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct NetworkStatusCommand {
    /// Destination address that triggered the error.
    pub destination: ShortAddress,
    /// Status code (Table 3-51).
    ///
    /// 0x00 = No route available,
    /// 0x01 = Tree link failure,
    /// 0x02 = Non-tree link failure,
    /// 0x03 = Low battery level,
    /// 0x04 = No routing capacity,
    /// 0x05 = No indirect capacity,
    /// 0x06 = Indirect transaction expiry,
    /// 0x07 = Target device unavailable,
    /// 0x08 = Target address unallocated,
    /// 0x09 = Parent link failure,
    /// 0x0A = Validate route,
    /// 0x0B = Source route failure,
    /// 0x0C = Many-to-one route failure,
    /// 0x0D = Address conflict.
    pub status_code: u8,
}

impl NetworkStatusCommand {
    /// R22 Table 3-51 — the destination address field names an address that
    /// two devices in this network are using (§3.6.1.9.3).
    pub const ADDRESS_CONFLICT: u8 = 0x0D;
    /// R22 Table 3-51 — a many-to-one route failed.
    pub const MANY_TO_ONE_ROUTE_FAILURE: u8 = 0x0C;
    /// R22 Table 3-51 — network address update, reported to the next higher
    /// layer when address conflict resolution assigns a new short address
    /// (§3.6.1.9.3).
    pub const NETWORK_ADDRESS_UPDATE: u8 = 0x10;
    /// R22 Table 3-51 — a link off the tree failed.
    pub const NON_TREE_LINK_FAILURE: u8 = 0x02;
    /// R22 Table 3-51 — no route is available.
    pub const NO_ROUTE_AVAILABLE: u8 = 0x00;
    /// R22 Table 3-51 — PAN identifier update, reported to the next higher
    /// layer when a Network Update command changes the short PAN ID
    /// (§3.6.1.13.2, §3.6.1.13.3).
    pub const PAN_ID_UPDATE: u8 = 0x0F;
    /// R22 Table 3-51 — a source route failed.
    pub const SOURCE_ROUTE_FAILURE: u8 = 0x0B;
    /// R22 Table 3-51 — a tree link failed.
    pub const TREE_LINK_FAILURE: u8 = 0x01;

    /// Parse a Network Status payload (after the command ID byte).
    #[inline]
    #[must_use = "a Network Status that does not parse is dropped"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let Some(&[status_code, lo, hi]) = data.first_chunk::<3>() else {
            return None;
        };
        Some(Self { destination: ShortAddress::new(u16::from_le_bytes([lo, hi])), status_code })
    }

    /// Serialize to buffer. Returns bytes written, 0 when `buf` is too
    /// short.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> usize {
        let [lo, hi] = self.destination.get().to_le_bytes();
        let Some(out) = buf.first_chunk_mut::<3>() else {
            return 0;
        };
        *out = [self.status_code, lo, hi];
        out.len()
    }
}

/// Link status entry (one router neighbor's link costs, R22 Figure 3-23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkStatusEntry {
    /// The router neighbor.
    pub address:       ShortAddress,
    /// This device's own estimate of the link cost *from* the neighbor
    /// (1..=7). R22 §3.4.8.3.2.
    pub incoming_cost: u8,
    /// The neighbor table's outgoing cost for this neighbor — the cost the
    /// neighbor last reported for the reverse direction. `0` means no Link
    /// Status naming this device has been received from it (R22 §3.6.1.5).
    pub outgoing_cost: u8,
}

impl LinkStatusEntry {
    /// The entry for `address` with `incoming_cost` and `outgoing_cost`.
    #[inline]
    #[must_use = "an entry does nothing until it is put in a Link Status"]
    pub const fn new(address: ShortAddress, incoming_cost: u8, outgoing_cost: u8) -> Self {
        Self { address, incoming_cost, outgoing_cost }
    }
}

/// Link Status command (NWK command ID 0x08) built for transmission.
///
/// R22 §3.4.8.3.1: the command options octet carries the entry count in bits
/// 0-4, the first-frame flag in bit 5 and the last-frame flag in bit 6. A
/// sender whose whole link status fits in one frame sets **both** flags.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LinkStatusCommand {
    /// The entries, in ascending network address order.
    pub entries:     Vec<LinkStatusEntry, LINK_STATUS_ENTRIES_PER_FRAME>,
    /// First frame of this sender's link status list.
    pub first_frame: bool,
    /// Last frame of this sender's link status list.
    pub last_frame:  bool,
}

impl LinkStatusCommand {
    /// An empty frame with the `first_frame` and `last_frame` flags.
    #[inline]
    #[must_use = "a command does nothing until it is serialized"]
    pub const fn new(first_frame: bool, last_frame: bool) -> Self {
        Self { entries: Vec::new(), first_frame, last_frame }
    }

    /// Serialize to buffer. Returns bytes written, or `None` if `buf` is too
    /// small for the whole list — a truncated list would advertise link costs
    /// for entries that are not in the frame.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Option<usize> {
        let size = self.wire_size();
        if buf.len() < size {
            return None;
        }
        let mut options = u8::try_from(self.entries.len()).ok()? & LINK_STATUS_COUNT_MASK;
        if self.first_frame {
            options |= LINK_STATUS_FIRST_FRAME;
        }
        if self.last_frame {
            options |= LINK_STATUS_LAST_FRAME;
        }
        let mut writer = Writer::new(buf);
        writer.byte(options)?;
        for entry in &self.entries {
            writer.u16(entry.address.get())?;
            // R22 Figure 3-23: incoming cost in bits 0-2, bit 3 reserved,
            // outgoing cost in bits 4-6, bit 7 reserved.
            writer.byte((entry.incoming_cost & 0x07) | ((entry.outgoing_cost & 0x07) << 4_u32))?;
        }
        Some(size)
    }

    /// Serialized size of this command's payload (after the command ID byte).
    #[inline]
    #[must_use = "the size is what the frame must hold"]
    pub const fn wire_size(&self) -> usize { self.entries.len().saturating_mul(3).saturating_add(1) }
}

/// A received Link Status command, borrowed from the authenticated payload.
///
/// Receive processing (R22 §3.6.3.4.2) only needs the covered address range
/// and this device's own entry, so the list is never copied: a sender may
/// legitimately carry up to [`MAX_LINK_STATUS_ENTRIES`] entries, which is more
/// than this stack ever transmits itself.
#[derive(Debug, Clone, Copy)]
pub struct LinkStatusReport<'frame> {
    /// The entries, three octets each.
    entries:     &'frame [u8],
    /// First frame of the sender's link status list.
    first_frame: bool,
    /// Last frame of the sender's link status list.
    last_frame:  bool,
}

impl<'frame> LinkStatusReport<'frame> {
    /// Whether `address` falls inside the range this frame describes.
    ///
    /// R22 §3.6.3.4.2 derives the range from the first and last addresses in
    /// the list together with the first-frame and last-frame flags: a first
    /// frame covers everything below its first entry and a last frame
    /// everything above its last entry, so a single frame (both flags) covers
    /// the whole address space and an intermediate fragment covers only the
    /// span it lists.
    #[inline]
    #[must_use = "a frame that does not cover this device says nothing about its link"]
    pub fn covers(&self, address: ShortAddress) -> bool {
        let mut entries = self.iter();
        let Some(first) = entries.next() else {
            // An empty list only says something when it is the sender's whole
            // link status: "no router neighbors at all".
            return self.first_frame && self.last_frame;
        };
        let last = entries.last().unwrap_or(first);
        let lower = if self.first_frame { 0 } else { first.address.get() };
        let upper = if self.last_frame { u16::MAX } else { last.address.get() };
        (lower..=upper).contains(&address.get())
    }

    /// First frame of the sender's link status list.
    #[inline]
    #[must_use = "the flag bounds the covered address range"]
    pub const fn first_frame(&self) -> bool { self.first_frame }

    /// The incoming cost this sender reported for `address`, if listed.
    #[inline]
    #[must_use = "the cost is this device's outgoing cost to the sender"]
    pub fn incoming_cost_for(&self, address: ShortAddress) -> Option<u8> {
        self.iter().find(|entry| entry.address == address).map(|entry| entry.incoming_cost)
    }

    /// Whether the frame lists no entry.
    #[inline]
    #[must_use = "an empty list covers only a whole link status"]
    pub const fn is_empty(&self) -> bool { self.entries.is_empty() }

    /// Iterate the entries in the order they appear on the wire (R22 requires
    /// ascending network address order).
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = LinkStatusEntry> + 'frame {
        self.entries.as_chunks::<3>().0.iter().map(|&[lo, hi, costs]| LinkStatusEntry {
            address:       ShortAddress::new(u16::from_le_bytes([lo, hi])),
            incoming_cost: costs & 0x07,
            outgoing_cost: (costs >> 4_u32) & 0x07,
        })
    }

    /// Last frame of the sender's link status list.
    #[inline]
    #[must_use = "the flag bounds the covered address range"]
    pub const fn last_frame(&self) -> bool { self.last_frame }

    /// The number of entries.
    #[inline]
    #[must_use = "the count is the number of router neighbors listed"]
    pub const fn len(&self) -> usize { self.entries.len().div_euclid(3) }

    /// Parse a Link Status payload (after the command ID byte).
    ///
    /// Returns `None` when the frame carries fewer entry octets than its own
    /// entry count claims: a short list would otherwise silently change the
    /// covered address range and, with it, whether a missing entry means
    /// "cost unknown" or "this frame says nothing about me".
    #[inline]
    #[must_use = "a Link Status that does not parse is dropped"]
    pub const fn parse(data: &'frame [u8]) -> Option<Self> {
        let (&options, rest) = data.split_first()?;
        let count = usize::from(options & LINK_STATUS_COUNT_MASK);
        Some(Self {
            entries:     rest.get(..count.saturating_mul(3))?,
            first_frame: options & LINK_STATUS_FIRST_FRAME != 0,
            last_frame:  options & LINK_STATUS_LAST_FRAME != 0,
        })
    }
}

/// Network Report command (NWK command ID 0x09) of type PAN identifier
/// conflict.
///
/// Payload (R22 Figure 3-24): command options, the 64-bit EPID of the
/// reporter's network, then `count` 16-bit PAN identifiers observed in the
/// reporter's neighborhood (R22 Figure 3-27).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PanIdConflictReport {
    /// The extended PAN identifier of the reporter's network.
    pub epid:    IeeeAddress,
    /// The PAN identifiers in the reporter's neighborhood.
    pub pan_ids: Vec<PanId, MAX_PAN_ID_CONFLICT_REPORT>,
}

impl PanIdConflictReport {
    /// A report of `epid`'s network naming no PAN identifier yet.
    #[inline]
    #[must_use = "a report does nothing until it is serialized"]
    pub const fn new(epid: IeeeAddress) -> Self { Self { epid, pan_ids: Vec::new() } }

    /// Parse a Network Report payload (after the command ID byte).
    ///
    /// Returns `None` for a truncated frame, and for a report command
    /// identifier this stack does not implement — R22 defines only PAN
    /// identifier conflict (0x00); 0x01..=0x07 are reserved.
    #[inline]
    #[must_use = "a Network Report that does not parse is dropped"]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(data);
        let options = reader.byte()?;
        let epid = reader.ieee()?;
        if options >> NWK_REPORT_ID_SHIFT != NWK_REPORT_PAN_ID_CONFLICT {
            return None;
        }
        let mut pan_ids = Vec::new();
        for _ in 0..options & NWK_REPORT_COUNT_MASK {
            let pan_id = PanId::new(reader.u16()?);
            // A report from a dense neighborhood may name more PAN IDs than
            // this build stores. The excess is dropped rather than rejecting
            // the report: every PAN ID that *is* kept still constrains the
            // replacement PAN ID choice.
            pan_ids.push(pan_id).unwrap_or_else(drop);
        }
        Some(Self { epid, pan_ids })
    }

    /// Serialize to buffer. Returns bytes written, or `None` if `buf` is too
    /// small for the whole report.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Option<usize> {
        let size = self.wire_size();
        if buf.len() < size {
            return None;
        }
        let count = u8::try_from(self.pan_ids.len()).ok()? & NWK_REPORT_COUNT_MASK;
        let mut writer = Writer::new(buf);
        writer.byte(count | (NWK_REPORT_PAN_ID_CONFLICT << NWK_REPORT_ID_SHIFT))?;
        writer.put(&self.epid)?;
        for pan_id in &self.pan_ids {
            writer.u16(pan_id.get())?;
        }
        Some(size)
    }

    /// Serialized size of this command's payload (after the command ID byte).
    #[inline]
    #[must_use = "the size is what the frame must hold"]
    pub const fn wire_size(&self) -> usize { self.pan_ids.len().saturating_mul(2).saturating_add(9) }
}

/// Network Update command (NWK command ID 0x0A) of type PAN identifier update.
///
/// Payload (R22 Figure 3-28): command options, the 64-bit EPID of the network
/// being updated, the sender's `nwkUpdateId`, then the single new 16-bit PAN
/// identifier (R22 Figure 3-31).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PanIdUpdate {
    /// The extended PAN identifier of the network being updated.
    pub epid:       IeeeAddress,
    /// The new PAN identifier.
    pub new_pan_id: PanId,
    /// The sender's `nwkUpdateId`.
    pub update_id:  u8,
}

impl PanIdUpdate {
    /// The size of the payload (after the command ID byte).
    pub const WIRE_SIZE: usize = 12;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(epid: IeeeAddress, new_pan_id: PanId, update_id: u8) -> Self {
        Self { epid, new_pan_id, update_id }
    }

    /// Parse a Network Update payload (after the command ID byte).
    ///
    /// Returns `None` for a truncated frame, an update command identifier
    /// other than PAN identifier update, or a record count other than the
    /// single record R22 §3.4.10.3.4 mandates for that type.
    #[inline]
    #[must_use = "a Network Update that does not parse is dropped"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(data);
        let options = reader.byte()?;
        let epid = reader.ieee()?;
        let update_id = reader.byte()?;
        let new_pan_id = PanId::new(reader.u16()?);
        if options >> NWK_REPORT_ID_SHIFT != NWK_UPDATE_PAN_ID_UPDATE || options & NWK_REPORT_COUNT_MASK != 1 {
            return None;
        }
        Some(Self { epid, new_pan_id, update_id })
    }

    /// Serialize to buffer. Returns bytes written, or `None` if `buf` is too
    /// small.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Option<usize> {
        let mut writer = Writer::new(buf);
        // R22 §3.4.10.3.4: a PAN identifier update carries exactly one record.
        writer.byte(1 | (NWK_UPDATE_PAN_ID_UPDATE << NWK_REPORT_ID_SHIFT))?;
        writer.put(&self.epid)?;
        writer.byte(self.update_id)?;
        writer.u16(self.new_pan_id.get())?;
        Some(writer.len)
    }
}

/// End Device Timeout Request (NWK command 0x0B).
///
/// Sent by an end device to its parent after joining/rejoining to request a
/// specific keepalive timeout. The parent uses this to decide how long to
/// keep the child in its neighbour table.
///
/// Payload (R22 §3.4.11):
/// - byte 0: Requested Timeout Enumeration, 0..=14 (0=10s, 1=2m, 2=4m, … 8=256m
///   default, … 14=16384m ≈ 11 days)
/// - byte 1: End Device Configuration — **reserved in R22 and always 0**.
///   Earlier drafts carried keepalive-capability bits here; a R22 parent
///   rejects a non-zero value, so this crate never sets one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EdTimeoutRequest {
    /// End Device Configuration — reserved in R22, always 0.
    pub ed_config:         u8,
    /// Requested Timeout Enumeration (0..=14), see table above.
    pub requested_timeout: u8,
}

impl EdTimeoutRequest {
    /// Create with the maximum timeout (enumeration 14 ≈ 11 days).
    #[inline]
    #[must_use = "a request does nothing until it is serialized"]
    pub const fn max_timeout() -> Self { Self { ed_config: 0, requested_timeout: ED_TIMEOUT_ENUM_REQUESTED } }

    /// Create a request for `requested_timeout`, rejecting undefined
    /// enumerations.
    #[inline]
    #[must_use = "a request does nothing until it is serialized"]
    pub const fn new(requested_timeout: u8) -> Option<Self> {
        if requested_timeout > ED_TIMEOUT_ENUM_MAX {
            return None;
        }
        Some(Self {
            // Reserved in R22 — see the type documentation.
            ed_config: 0,
            requested_timeout,
        })
    }

    /// Parse a request payload, rejecting undefined enumerations and any
    /// non-zero reserved End Device Configuration byte. Trailing bytes from a
    /// future revision are ignored.
    #[inline]
    #[must_use = "a request that does not parse is refused"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let Some(&[requested_timeout, ed_config]) = data.first_chunk::<2>() else {
            return None;
        };
        if requested_timeout > ED_TIMEOUT_ENUM_MAX || ed_config != 0 {
            return None;
        }
        Some(Self { ed_config, requested_timeout })
    }

    /// Serialize to buffer. Returns bytes written, 0 when `buf` is too
    /// short.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> usize {
        let Some(out) = buf.first_chunk_mut::<2>() else {
            return 0;
        };
        *out = [self.requested_timeout, self.ed_config];
        out.len()
    }

    /// The requested timeout in seconds, or `None` if the enumeration is
    /// undefined.
    #[inline]
    #[must_use = "the timeout is the child's keepalive deadline"]
    pub const fn timeout_seconds(&self) -> Option<u32> { ed_timeout_enum_to_seconds(self.requested_timeout) }
}

/// End Device Timeout Response (NWK command 0x0C).
///
/// Payload (R22 §3.4.12):
/// - byte 0: status (0x00 success, 0x01 incorrect value)
/// - byte 1: `nwkParentInformation` — bit0 MAC Data Poll keepalive, bit1 End
///   Device Timeout Request keepalive, other bits reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EdTimeoutResponse {
    /// Parent information: bit0 = MAC Data Poll Keepalive supported,
    /// bit1 = End Device Timeout Request keepalive supported.
    pub parent_info: u8,
    /// 0x00 = success, 0x01 = incorrect value.
    pub status:      u8,
}

impl EdTimeoutResponse {
    /// A response with `status` and `parent_info`.
    #[inline]
    #[must_use = "a response does nothing until it is serialized"]
    pub const fn new(status: u8, parent_info: u8) -> Self { Self { parent_info, status } }

    /// Parse a response payload. Exactly two bytes are meaningful; trailing
    /// bytes added by a future revision are ignored rather than rejected.
    #[inline]
    #[must_use = "a response that does not parse is dropped"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let Some(&[status, parent_info]) = data.first_chunk::<2>() else {
            return None;
        };
        Some(Self { parent_info, status })
    }

    /// Serialize to buffer. Returns bytes written, 0 when `buf` is too
    /// short.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> usize {
        let Some(out) = buf.first_chunk_mut::<2>() else {
            return 0;
        };
        *out = [self.status, self.parent_info];
        out.len()
    }
}

/// Convert a Requested Timeout Enumeration into seconds.
///
/// R22 Table 3-59 is arithmetic rather than a table lookup: enumeration 0 is
/// 10 seconds and every other enumeration `n` is `2^(n-1) * 2` minutes, i.e.
/// `120 << (n - 1)` seconds. Values above [`ED_TIMEOUT_ENUM_MAX`] are not
/// defined and are rejected instead of being clamped, so a corrupt persisted
/// or received enumeration can never silently become a valid deadline.
#[inline]
#[must_use = "the timeout is a keepalive deadline"]
pub const fn ed_timeout_enum_to_seconds(timeout_enum: u8) -> Option<u32> {
    match timeout_enum {
        0 => Some(10),
        1..=ED_TIMEOUT_ENUM_MAX => 120_u32.checked_shl(timeout_enum.wrapping_sub(1).widen()),
        _ => None,
    }
}

/// The End Device Timeout enumeration a parent applies to a child whose
/// enumeration comes from outside the R22 exchange.
///
/// For an enumeration from a backup or a host, that is the value itself when
/// it is defined (0 to [`ED_TIMEOUT_ENUM_MAX`]), otherwise the R22 default
/// [`ED_TIMEOUT_ENUM_DEFAULT`] (256 min).
///
/// An unknown value is never widened to the longest window: a child the
/// parent knows nothing about gets exactly what a child that never
/// negotiated gets.
#[inline]
#[must_use = "the enumeration is the child's timeout"]
pub const fn ed_timeout_enum_or_default(timeout_enum: u8) -> u8 {
    if timeout_enum <= ED_TIMEOUT_ENUM_MAX { timeout_enum } else { ED_TIMEOUT_ENUM_DEFAULT }
}

#[cfg(test)]
mod tests {
    use super::{
        ED_TIMEOUT_ENUM_DEFAULT,
        ED_TIMEOUT_ENUM_MAX,
        EdTimeoutRequest,
        EdTimeoutResponse,
        LINK_STATUS_FIRST_FRAME,
        LINK_STATUS_LAST_FRAME,
        LinkStatusCommand,
        LinkStatusEntry,
        LinkStatusReport,
        NWK_REPORT_ID_SHIFT,
        NwkCommandId,
        NwkHeader,
        PanIdConflictReport,
        PanIdUpdate,
        RouteReply,
        RouteRequest,
        ed_timeout_enum_or_default,
        ed_timeout_enum_to_seconds,
    };
    use zigbee_types::{PanId, ShortAddress};

    #[test]
    fn every_command_identifier_round_trips_through_its_wire_code() {
        for code in 0x01..=0x0D_u8 {
            assert_eq!(NwkCommandId::from_u8(code).map(u8::from), Some(code));
        }
        assert_eq!(NwkCommandId::from_u8(0x00), None);
        assert_eq!(NwkCommandId::from_u8(0x0E), None);
    }

    /// `parts` one after the other in an array of `N` bytes.
    fn concat<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
        let mut out = [0_u8; N];
        for (slot, &byte) in out.iter_mut().zip(parts.iter().flat_map(|part| part.iter())) {
            *slot = byte;
        }
        out
    }

    #[test]
    fn rejects_malformed_source_route_subframes() {
        let malformed: &[&[u8]] = &[
            // Missing relay count and index.
            &[0x08, 0x04, 1, 0, 2, 0, 5, 1],
            // Missing relay index.
            &[0x08, 0x04, 1, 0, 2, 0, 5, 1, 1],
            // Empty relay list with a non-zero index.
            &[0x08, 0x04, 1, 0, 2, 0, 5, 1, 0, 1],
            // Relay index outside the list.
            &[0x08, 0x04, 1, 0, 2, 0, 5, 1, 1, 1, 3, 0],
            // Truncated relay list.
            &[0x08, 0x04, 1, 0, 2, 0, 5, 1, 2, 1, 3, 0],
        ];

        for frame in malformed {
            assert!(NwkHeader::parse(frame).is_none(), "{frame:02X?}");
        }
    }

    #[test]
    fn accepts_an_empty_source_route_as_direct_delivery() {
        // Telink zb_sdk gateway: source-route flag, relay count 0, index 0,
        // followed by the payload.
        let frame: &[u8] = &[0x48, 0x04, 0x74, 0xF3, 0x00, 0x00, 0x1E, 0x28, 0, 0, 0xAA];
        let (hdr, consumed) = assert_some!(NwkHeader::parse(frame));
        let route = assert_some!(hdr.source_route.as_ref());
        assert_eq!((route.relay_count, route.relay_index), (0, 0));
        assert!(route.relay_list.is_empty());
        assert_eq!(consumed, frame.len().saturating_sub(1));
        let mut out = [0_u8; 16];
        let written = hdr.serialize(&mut out);
        assert_eq!(out.get(..written), frame.get(..consumed));
    }

    #[test]
    fn rejects_frames_with_truncated_optional_header_fields() {
        // Destination IEEE flagged (bit 11) but only 4 bytes follow.
        let dst_ieee: &[u8] = &[0x08, 0x08, 1, 0, 2, 0, 5, 1, 1, 2, 3, 4];
        // Source IEEE flagged (bit 12) but only 7 bytes follow.
        let src_ieee: &[u8] = &[0x08, 0x10, 1, 0, 2, 0, 5, 1, 1, 2, 3, 4, 5, 6, 7];
        // Multicast flagged (bit 8) but the multicast control byte is missing.
        let multicast: &[u8] = &[0x08, 0x01, 1, 0, 2, 0, 5, 1];
        for frame in [dst_ieee, src_ieee, multicast] {
            assert!(NwkHeader::parse(frame).is_none(), "{frame:02X?}");
        }

        // The complete versions parse and consume every optional field.
        let full: [u8; 8 + 8 + 8 + 1 + 2] =
            concat(&[&[0x08, 0x19, 1, 0, 2, 0, 5, 1], &[0xD1; 8], &[0x51; 8], &[0x0C], &[0xAA, 0xBB]]);
        let (hdr, consumed) = assert_some!(NwkHeader::parse(&full));
        assert_eq!(consumed, 25);
        assert_eq!(hdr.dst_ieee, Some([0xD1; 8]));
        assert_eq!(hdr.src_ieee, Some([0x51; 8]));
        assert_eq!(hdr.multicast_control, Some(0x0C));
    }

    #[test]
    fn rejects_frames_with_a_foreign_protocol_version() {
        // Same header with protocol version 2 (0x08) parses; 1 and 3 do not.
        assert!(NwkHeader::parse(&[0x08, 0x00, 1, 0, 2, 0, 5, 1]).is_some());
        assert!(NwkHeader::parse(&[0x04, 0x00, 1, 0, 2, 0, 5, 1]).is_none());
        assert!(NwkHeader::parse(&[0x0C, 0x00, 1, 0, 2, 0, 5, 1]).is_none());
    }

    #[test]
    fn a_header_that_does_not_fit_the_buffer_writes_nothing_usable() {
        let (hdr, consumed) = assert_some!(NwkHeader::parse(&[0x08, 0x00, 1, 0, 2, 0, 5, 1]));
        assert_eq!(consumed, 8);
        let mut short = [0_u8; 7];
        assert_eq!(hdr.serialize(&mut short), 0);
        let mut exact = [0_u8; 8];
        assert_eq!(hdr.serialize(&mut exact), 8);
    }

    #[test]
    fn route_request_destination_ieee_bit_follows_the_address() {
        // R22 §3.4.1.3.1: bit 5 is set if, and only if, the IEEE address is
        // carried. Many-to-one bits (3-4) and the multicast bit (6) pass.
        let with_ieee = RouteRequest {
            command_options:  0x08,
            dst_addr:         ShortAddress::new(0x23D9),
            dst_ieee:         Some([0x5D, 0x5C, 0x5B, 0x5A, 0x00, 0x4B, 0x12, 0x00]),
            path_cost:        0,
            route_request_id: 0x12,
        };
        let mut buf = [0_u8; 16];
        let with_len = with_ieee.serialize(&mut buf);
        let on_air = assert_some!(buf.get(..with_len));
        assert_eq!(on_air, &[0x28, 0x12, 0xD9, 0x23, 0x00, 0x5D, 0x5C, 0x5B, 0x5A, 0x00, 0x4B, 0x12, 0x00]);
        let parsed = assert_some!(RouteRequest::parse(on_air));
        assert_eq!(parsed.dst_ieee, with_ieee.dst_ieee);

        // A stale bit without an address is not put on air.
        let without = RouteRequest { command_options: 0x20, dst_ieee: None, ..with_ieee };
        let without_len = without.serialize(&mut buf);
        assert_eq!(buf.get(..without_len), Some([0x00, 0x12, 0xD9, 0x23, 0x00].as_slice()));
    }

    #[test]
    fn route_commands_reject_truncated_optional_ieee_addresses() {
        // RREQ with the destination-IEEE option but only 3 address bytes.
        assert!(RouteRequest::parse(&[0x20, 1, 0x34, 0x12, 0, 1, 2, 3]).is_none());
        let request: [u8; 13] = concat(&[&[0x20, 1, 0x34, 0x12, 0], &[0xEE; 8]]);
        assert_eq!(assert_some!(RouteRequest::parse(&request)).dst_ieee, Some([0xEE; 8]));

        // RREP with both IEEE options: originator complete, responder cut
        // short.
        let truncated: [u8; 7 + 8 + 4] = concat(&[&[0x30, 1, 1, 0, 2, 0, 3]]);
        assert!(RouteReply::parse(&truncated).is_none());
        // Originator IEEE flagged but absent.
        assert!(RouteReply::parse(&[0x10, 1, 1, 0, 2, 0, 3]).is_none());
        let complete: [u8; 7 + 16] = concat(&[&[0x30, 1, 1, 0, 2, 0, 3], &[0x0A; 8], &[0x0B; 8]]);
        let parsed = assert_some!(RouteReply::parse(&complete));
        assert_eq!(parsed.originator_ieee, Some([0x0A; 8]));
        assert_eq!(parsed.responder_ieee, Some([0x0B; 8]));
    }

    #[test]
    fn ed_timeout_request_reserves_the_configuration_byte() {
        let mut buf = [0xAA_u8; 2];
        assert_eq!(EdTimeoutRequest::max_timeout().serialize(&mut buf), 2);
        assert_eq!(buf, [ED_TIMEOUT_ENUM_MAX, 0x00]);

        let mut default_buf = [0xAA_u8; 2];
        assert_eq!(assert_some!(EdTimeoutRequest::new(8)).serialize(&mut default_buf), 2);
        assert_eq!(default_buf, [8, 0x00]);
    }

    #[test]
    fn an_undefined_enumeration_from_outside_falls_back_to_the_default() {
        for defined in 0..=ED_TIMEOUT_ENUM_MAX {
            assert_eq!(ed_timeout_enum_or_default(defined), defined);
        }
        for undefined in [ED_TIMEOUT_ENUM_MAX.saturating_add(1), 0x7F, 0xFF] {
            assert_eq!(
                ed_timeout_enum_or_default(undefined),
                ED_TIMEOUT_ENUM_DEFAULT,
                "never widened to the longest window"
            );
        }
    }

    #[test]
    fn ed_timeout_request_rejects_undefined_enumerations() {
        assert_eq!(EdTimeoutRequest::new(ED_TIMEOUT_ENUM_MAX.saturating_add(1)), None);
        assert_eq!(EdTimeoutRequest::new(0xFF), None);
        assert!(EdTimeoutRequest::new(0).is_some());
        assert!(EdTimeoutRequest::new(ED_TIMEOUT_ENUM_MAX).is_some());
    }

    #[test]
    fn ed_timeout_request_parse_enforces_the_wire_contract() {
        assert_eq!(EdTimeoutRequest::parse(&[14]), None);
        // Reserved End Device Configuration byte must be zero in R22.
        assert_eq!(EdTimeoutRequest::parse(&[14, 0x02]), None);
        assert_eq!(EdTimeoutRequest::parse(&[15, 0x00]), None);
        assert_eq!(EdTimeoutRequest::parse(&[14, 0x00, 0x99]), Some(EdTimeoutRequest::max_timeout()));
    }

    #[test]
    fn ed_timeout_enumeration_seconds_are_arithmetic() {
        assert_eq!(ed_timeout_enum_to_seconds(0), Some(10));
        assert_eq!(ed_timeout_enum_to_seconds(1), Some(120));
        assert_eq!(ed_timeout_enum_to_seconds(2), Some(240));
        assert_eq!(ed_timeout_enum_to_seconds(8), Some(256 * 60));
        // 16384 minutes.
        assert_eq!(ed_timeout_enum_to_seconds(14), Some(0x4000 * 60));
        assert_eq!(ed_timeout_enum_to_seconds(15), None);
        assert_eq!(ed_timeout_enum_to_seconds(0xFF), None);
    }

    #[test]
    fn ed_timeout_response_round_trips_and_ignores_trailing_bytes() {
        let response = EdTimeoutResponse::new(0x00, 0x03);
        let mut buf = [0xAA_u8; 2];
        assert_eq!(response.serialize(&mut buf), 2);
        assert_eq!(buf, [0x00, 0x03]);
        assert_eq!(EdTimeoutResponse::parse(&buf), Some(response));
        assert_eq!(EdTimeoutResponse::parse(&[0x00, 0x03, 0x77]), Some(response));
        assert_eq!(EdTimeoutResponse::parse(&[0x00]), None);
    }

    // ── R22 §3.4.8 Link Status ──────────────────────────────────

    #[test]
    fn link_status_options_and_cost_octet_match_r22_bit_layout() {
        // R22 Figure 3-22: entry count bits 0-4, first frame bit 5, last frame
        // bit 6. R22 Figure 3-23: incoming cost bits 0-2, bit 3 reserved,
        // outgoing cost bits 4-6, bit 7 reserved.
        let mut command = LinkStatusCommand::new(true, true);
        assert_ok!(command.entries.push(LinkStatusEntry::new(ShortAddress::new(0x1234), 3, 5)));

        let mut buf = [0xAA_u8; 8];
        assert_eq!(command.serialize(&mut buf), Some(4));
        let payload = assert_some!(buf.get(..4));
        assert_eq!(payload, [0x61, 0x34, 0x12, 0x53]);

        let report = assert_some!(LinkStatusReport::parse(payload), "the frame parses");
        assert!(report.first_frame() && report.last_frame());
        assert_eq!(report.len(), 1);
        let entry = assert_some!(report.iter().next());
        assert_eq!(entry.address, ShortAddress::new(0x1234));
        assert_eq!(entry.incoming_cost, 3);
        assert_eq!(entry.outgoing_cost, 5);
    }

    #[test]
    fn link_status_reserved_bits_are_not_decoded_as_cost() {
        // Bits 3 and 7 are reserved: a sender that sets them must not change
        // the costs a receiver reads.
        let report = assert_some!(LinkStatusReport::parse(&[0x61, 0x34, 0x12, 0x53 | 0x88]), "the frame parses");
        let entry = assert_some!(report.iter().next());
        assert_eq!(entry.incoming_cost, 3);
        assert_eq!(entry.outgoing_cost, 5);
    }

    #[test]
    fn link_status_rejects_a_list_shorter_than_its_entry_count() {
        // Two entries claimed, one supplied: the covered range and the
        // "listed or not" answer would both be wrong.
        assert!(LinkStatusReport::parse(&[0x62, 0x34, 0x12, 0x11]).is_none());
        assert!(LinkStatusReport::parse(&[]).is_none());
    }

    #[test]
    fn link_status_covered_range_follows_the_first_and_last_flags() {
        let entries = [0x02_u8 | LINK_STATUS_FIRST_FRAME, 0x00, 0x10, 0x11, 0x00, 0x20, 0x11];
        let first = assert_some!(LinkStatusReport::parse(&entries), "the frame parses");
        // A first frame covers everything below its first entry ...
        assert!(first.covers(ShortAddress::new(0x0001)));
        assert!(first.covers(ShortAddress::new(0x2000)));
        // ... but nothing above its last entry, because a later frame does.
        assert!(!first.covers(ShortAddress::new(0x2001)));

        let last_entries = [0x02_u8 | LINK_STATUS_LAST_FRAME, 0x00, 0x20, 0x11, 0x00, 0x30, 0x11];
        let last = assert_some!(LinkStatusReport::parse(&last_entries), "the frame parses");
        assert!(!last.covers(ShortAddress::new(0x1FFF)));
        assert!(last.covers(ShortAddress::new(0x3000)));
        assert!(last.covers(ShortAddress::new(0xF000)));

        let middle_entries = [0x02_u8, 0x00, 0x20, 0x11, 0x00, 0x30, 0x11];
        let middle = assert_some!(LinkStatusReport::parse(&middle_entries), "the frame parses");
        assert!(!middle.covers(ShortAddress::new(0x1000)));
        assert!(middle.covers(ShortAddress::new(0x2500)));
        assert!(!middle.covers(ShortAddress::new(0x4000)));
    }

    #[test]
    fn an_empty_single_frame_link_status_covers_every_address() {
        // "I have no router neighbours at all" is a statement about the whole
        // address space; an empty *fragment* says nothing.
        let whole = assert_some!(
            LinkStatusReport::parse(&[LINK_STATUS_FIRST_FRAME | LINK_STATUS_LAST_FRAME]),
            "the frame parses"
        );
        assert!(whole.covers(ShortAddress::new(0x1234)));
        assert_eq!(whole.incoming_cost_for(ShortAddress::new(0x1234)), None);

        let fragment = assert_some!(LinkStatusReport::parse(&[0x00]), "the frame parses");
        assert!(!fragment.covers(ShortAddress::new(0x1234)));
    }

    // ── R22 §3.4.9 / §3.4.10 Network Report and Network Update ──

    #[test]
    fn pan_id_conflict_report_round_trips_with_the_r22_field_order() {
        let mut report = PanIdConflictReport::new([0x11; 8]);
        assert_ok!(report.pan_ids.push(PanId::new(0x1234)));
        assert_ok!(report.pan_ids.push(PanId::new(0xABCD)));

        let mut buf = [0xAA_u8; 16];
        assert_eq!(report.serialize(&mut buf), Some(13));
        // Command options: count 2 in bits 0-4, report identifier 0 (PAN ID
        // conflict) in bits 5-7.
        let expected: [u8; 13] = concat(&[&[0x02], &[0x11; 8], &[0x34, 0x12, 0xCD, 0xAB]]);
        let payload = assert_some!(buf.get(..13));
        assert_eq!(payload, expected);
        assert_eq!(PanIdConflictReport::parse(payload), Some(report));
    }

    #[test]
    fn network_report_rejects_reserved_types_and_truncation() {
        // Reserved report type 1.
        let reserved: [u8; 13] = concat(&[&[0x02 | (1 << NWK_REPORT_ID_SHIFT)]]);
        assert!(PanIdConflictReport::parse(&reserved).is_none());

        // Two PAN IDs claimed, only one supplied.
        let truncated: [u8; 12] = concat(&[&[0x02]]);
        assert!(PanIdConflictReport::parse(&truncated).is_none());
        assert!(PanIdConflictReport::parse(&[0x00; 8]).is_none());
    }

    // A PAN identifier update is written and read back at compile time.
    const _: () = {
        let update = PanIdUpdate::new([0x22; 8], PanId::new(0xBEEF), 7);
        let mut buf = [0xAA_u8; PanIdUpdate::WIRE_SIZE];
        assert!(
            matches!(update.serialize(&mut buf), Some(PanIdUpdate::WIRE_SIZE)),
            "the update does not fill its size"
        );
        let Some(parsed) = PanIdUpdate::parse(&buf) else { panic!("the written update does not parse") };
        assert!(
            parsed.epid == update.epid
                && parsed.new_pan_id == update.new_pan_id
                && parsed.update_id == update.update_id,
            "the update does not round-trip"
        );
    };

    #[test]
    fn pan_id_update_round_trips_with_the_r22_field_order() {
        let update = PanIdUpdate { epid: [0x22; 8], new_pan_id: PanId::new(0xBEEF), update_id: 7 };
        let mut buf = [0xAA_u8; PanIdUpdate::WIRE_SIZE];
        assert_eq!(update.serialize(&mut buf), Some(12));
        // One record, update identifier 0 (PAN identifier update).
        let expected: [u8; PanIdUpdate::WIRE_SIZE] = concat(&[&[0x01], &[0x22; 8], &[7], &[0xEF, 0xBE]]);
        assert_eq!(buf, expected);
        assert_eq!(PanIdUpdate::parse(&buf), Some(update));
    }

    #[test]
    fn network_update_rejects_reserved_types_and_wrong_record_counts() {
        // Reserved update type 1.
        let reserved: [u8; PanIdUpdate::WIRE_SIZE] = concat(&[&[0x01 | (1 << NWK_REPORT_ID_SHIFT)]]);
        assert!(PanIdUpdate::parse(&reserved).is_none());

        // R22 §3.4.10.3.4 allows exactly one record.
        let two_records: [u8; PanIdUpdate::WIRE_SIZE] = concat(&[&[0x02]]);
        assert!(PanIdUpdate::parse(&two_records).is_none());

        assert!(PanIdUpdate::parse(&[0x01; 11]).is_none());
    }
}
