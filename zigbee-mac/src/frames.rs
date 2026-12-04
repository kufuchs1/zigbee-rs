//! Shared IEEE 802.15.4 MAC frame builders and parsers.
//!
//! These functions are platform-independent: the software MAC core builds
//! and parses every frame through them, so each backend sends and accepts
//! exactly the same framings.

use crate::primitives::{
    AddressMode,
    AssociationStatus,
    CapabilityInfo,
    DisassociateReason,
    MAX_BEACON_PENDING_ADDRESSES,
    MacCommandEvent,
    MlmeAssociateIndication,
    MlmeAssociateResponse,
    MlmeBeaconRequestIndication,
    MlmeDataRequestIndication,
    MlmeOrphanIndication,
    PanDescriptor,
    SuperframeSpec,
    ZigbeeBeaconPayload,
};
use zigbee_types::{IeeeAddress, MacAddress, PanId, ShortAddress};

/// Frame control: destination addressing mode short (bits 10-11 = 0b10).
const FC_DST_SHORT: u16 = 0x0800;
/// Frame control: destination addressing mode extended (bits 10-11 = 0b11).
const FC_DST_EXTENDED: u16 = 0x0C00;
/// Frame control: source addressing mode short (bits 14-15 = 0b10).
const FC_SRC_SHORT: u16 = 0x8000;
/// Frame control: source addressing mode extended (bits 14-15 = 0b11).
const FC_SRC_EXTENDED: u16 = 0xC000;
/// IEEE 802.15.4 Coordinator Realignment MAC command identifier.
pub const MAC_CMD_COORDINATOR_REALIGNMENT: u8 = 0x08;
/// IEEE 802.15.4 Orphan Notification MAC command identifier.
pub const MAC_CMD_ORPHAN_NOTIFICATION: u8 = 0x06;
/// `aUnitBackoffPeriod` for the 2.4 GHz O-QPSK PHY: 20 symbols × 16 µs.
pub const UNIT_BACKOFF_PERIOD_US: u64 = 320;

/// Why a frame could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameBuildError {
    /// The frame does not fit its buffer.
    FrameTooLong,
    /// A field holds a value the frame must not carry.
    InvalidParameter,
}

/// A decoded Coordinator Realignment payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CoordinatorRealignment {
    /// The logical channel of the PAN.
    pub channel:           u8,
    /// Short address of the coordinator that realigns.
    pub coordinator_short: ShortAddress,
    /// The PAN ID.
    pub pan_id:            PanId,
    /// Address assigned to the realigned device (`0xFFFF` in a broadcast
    /// realignment, which does not re-address anyone).
    pub short_address:     ShortAddress,
}

/// The fields of a data frame for [`build_data_frame`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct DataFrame<'payload> {
    /// Acknowledgment Request.
    pub ack_request:   bool,
    /// Destination PAN ID and address.
    pub dst_address:   &'payload MacAddress,
    /// Frame Pending.
    pub frame_pending: bool,
    /// The source address in [`AddressMode::Extended`].
    pub own_extended:  &'payload IeeeAddress,
    /// The source address in [`AddressMode::Short`].
    pub own_short:     ShortAddress,
    /// The MAC payload.
    pub payload:       &'payload [u8],
    /// Sequence number.
    pub sequence:      u8,
    /// Source addressing mode; a source address shares the destination's
    /// PAN ID (PAN ID compression).
    pub src_addr_mode: AddressMode,
}

/// Per-device xorshift32 used for CSMA backoff on radios without a usable
/// hardware RNG.
///
/// The seed mixes the EUI-64 (unique per device, so two nodes never share a
/// sequence) with whatever runtime jitter the platform can offer (timer ticks,
/// RSSI noise). Callers should keep stirring jitter in via [`Self::mix`]. This
/// is *not* a cryptographic RNG and must never feed key or nonce material.
#[derive(Debug, Clone, Copy)]
pub struct BackoffRng {
    /// The xorshift32 state, never zero.
    state: u32,
}

impl BackoffRng {
    /// Stir additional runtime jitter into the state.
    #[inline]
    pub const fn mix(&mut self, jitter: u32) {
        self.state = (self.state ^ jitter.wrapping_mul(0x85EB_CA6B)).max(1);
        self.next_u32();
    }

    /// Seed from the device EUI-64 and an initial jitter word.
    #[inline]
    #[must_use = "the generator is only built"]
    pub const fn new(eui64: &IeeeAddress, jitter: u32) -> Self {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = *eui64;
        let low = u32::from_le_bytes([b0, b1, b2, b3]);
        let high = u32::from_le_bytes([b4, b5, b6, b7]);
        let mut rng = Self { state: (low ^ high.rotate_left(16) ^ 0x9E37_79B9).max(1) };
        rng.mix(jitter);
        rng
    }

    /// Next pseudo-random word.
    #[inline]
    pub const fn next_u32(&mut self) -> u32 {
        let mut word = self.state;
        word ^= word << 13_u8;
        word ^= word >> 17_u8;
        word ^= word << 5_u8;
        self.state = word.max(1);
        word
    }
}

// ── Frame builders ──────────────────────────────────────────────

/// Build a Beacon Request MAC command (broadcast, no ACK).
#[inline]
#[must_use = "the frame is only built"]
pub const fn build_beacon_request(seq: u8) -> [u8; 8] {
    // FC: command(0x03), dst=short, no src, no ACK, no PAN compress
    // 0x0803: type=011, dst_mode=10, src_mode=00
    let [fc0, fc1] = 0x0803_u16.to_le_bytes();
    [
        fc0, fc1, seq, 0xFF, 0xFF, // dst PAN = broadcast
        0xFF, 0xFF, // dst addr = broadcast
        0x07, // Beacon Request command ID
    ]
}

/// The frame made of `parts`, in order.
///
/// # Errors
///
/// [`FrameBuildError::FrameTooLong`] when they do not fit `N` bytes.
fn assemble<const N: usize>(parts: &[&[u8]]) -> Result<heapless::Vec<u8, N>, FrameBuildError> {
    let mut frame = heapless::Vec::new();
    for part in parts {
        frame.extend_from_slice(part).or(Err(FrameBuildError::FrameTooLong))?;
    }
    Ok(frame)
}

/// The address field of `address` without its PAN ID, in on-air order.
const fn address_field(address: &MacAddress) -> heapless::Vec<u8, 8> {
    match *address {
        MacAddress::Short(_, short) => heapless::Vec::from_array(short.get().to_le_bytes()),
        MacAddress::Extended(_, extended) => heapless::Vec::from_array(extended),
        _ => heapless::Vec::new(),
    }
}

/// The frame control's destination addressing mode for `address`.
const fn dst_mode_bits(address: &MacAddress) -> u16 {
    match *address {
        MacAddress::Short(_, _) => FC_DST_SHORT,
        MacAddress::Extended(_, _) => FC_DST_EXTENDED,
        _ => 0,
    }
}

/// Build an Association Request MAC command.
///
/// An unassociated device uses source PAN ID `0xFFFF`, so PAN ID compression
/// must be clear. This matches IEEE 802.15.4 association framing and Telink's
/// reference stack (`0xC823` for a short-addressed coordinator).
#[inline]
#[must_use = "the frame is only built"]
pub fn build_association_request(
    seq: u8,
    coord: &MacAddress,
    own_extended: &IeeeAddress,
    cap: &CapabilityInfo,
) -> heapless::Vec<u8, 32> {
    // Command, ACK request, extended source; the coordinator's mode.
    let frame_control = 0xC023 | dst_mode_bits(coord);
    // At most 25 bytes: never too long.
    assemble(&[
        &frame_control.to_le_bytes(),
        &[seq],
        &coord.pan_id().get().to_le_bytes(),
        &address_field(coord),
        &PanId::BROADCAST.get().to_le_bytes(),
        own_extended,
        // Association Request command ID.
        &[0x01, cap.to_byte()],
    ])
    .unwrap_or_default()
}

/// Build a Data Request MAC command with IEEE (extended) source address.
///
/// Used for indirect frame retrieval (polling parent).
/// Uses PAN compression because the associated child and parent share a PAN.
#[inline]
#[must_use = "the frame is only built"]
pub fn build_data_request(seq: u8, coord: &MacAddress, own_extended: &IeeeAddress) -> heapless::Vec<u8, 24> {
    // Command, ACK request, PAN ID compression, extended source.
    let frame_control = 0xC063 | dst_mode_bits(coord);
    // At most 22 bytes: never too long.
    assemble(&[
        &frame_control.to_le_bytes(),
        &[seq],
        &coord.pan_id().get().to_le_bytes(),
        &address_field(coord),
        own_extended,
        // Data Request command ID.
        &[0x04],
    ])
    .unwrap_or_default()
}

/// Build a Data Request MAC command with SHORT source address.
///
/// Used after association when we have a short address assigned.
/// Uses PAN compression because the associated child and parent share a PAN.
#[inline]
#[must_use = "the frame is only built"]
pub fn build_data_request_short(seq: u8, coord: &MacAddress, own_short: ShortAddress) -> heapless::Vec<u8, 24> {
    // Command, ACK request, PAN ID compression, short source.
    let frame_control = 0x8063 | dst_mode_bits(coord);
    // At most 16 bytes: never too long.
    assemble(&[
        &frame_control.to_le_bytes(),
        &[seq],
        &coord.pan_id().get().to_le_bytes(),
        &address_field(coord),
        &own_short.get().to_le_bytes(),
        // Data Request command ID.
        &[0x04],
    ])
    .unwrap_or_default()
}

/// Build an on-demand IEEE 802.15.4 beacon for a Zigbee non-beacon network.
///
/// The superframe uses BO=15, SO=15 and final CAP slot=15. Zigbee does not
/// allocate GTS slots, so the GTS Specification is zero. Pending short and
/// extended addresses are encoded in the bounded Pending Address fields.
///
/// # Errors
///
/// [`FrameBuildError::InvalidParameter`] for more pending addresses than
/// [`MAX_BEACON_PENDING_ADDRESSES`], a broadcast source PAN, or a broadcast
/// or reserved source or pending address; [`FrameBuildError::FrameTooLong`]
/// when the beacon payload does not fit.
#[inline]
pub fn build_nonbeacon_beacon(
    sequence: u8,
    source: &MacAddress,
    pan_coordinator: bool,
    association_permit: bool,
    pending_short_addresses: &[ShortAddress],
    pending_extended_addresses: &[IeeeAddress],
    beacon_payload: &[u8],
) -> Result<heapless::Vec<u8, 125>, FrameBuildError> {
    if pending_short_addresses.len() > MAX_BEACON_PENDING_ADDRESSES
        || pending_extended_addresses.len() > MAX_BEACON_PENDING_ADDRESSES
        || source.pan_id() == PanId::BROADCAST
        || !is_unicast_mac_address(source)
        || pending_short_addresses.iter().any(|address| address.get() >= 0xFFF8)
        || pending_extended_addresses.contains(&[0xFF; 8])
    {
        return Err(FrameBuildError::InvalidParameter);
    }

    // Beacon, no ACK/security/PAN compression.
    let frame_control = match *source {
        MacAddress::Short(_, _) => FC_SRC_SHORT,
        MacAddress::Extended(_, _) => FC_SRC_EXTENDED,
        _ => return Err(FrameBuildError::InvalidParameter),
    };
    // BO = SO = final CAP slot = 15; PAN Coordinator (bit 14) and
    // Association Permit (bit 15).
    let mut superframe_spec = 0x0FFF_u16;
    if pan_coordinator {
        superframe_spec |= 0x4000;
    }
    if association_permit {
        superframe_spec |= 0x8000;
    }
    // Pending Address Specification: the short count in bits 0-2, the
    // extended count in bits 4-6 (each at most 7).
    let pending_spec = u8::try_from(pending_short_addresses.len() | (pending_extended_addresses.len() << 4_u8))
        .or(Err(FrameBuildError::InvalidParameter))?;

    let mut frame = assemble(&[
        &frame_control.to_le_bytes(),
        &[sequence],
        &source.pan_id().get().to_le_bytes(),
        &address_field(source),
        &superframe_spec.to_le_bytes(),
        // An empty GTS Specification.
        &[0, pending_spec],
    ])?;
    for address in pending_short_addresses {
        frame.extend_from_slice(&address.get().to_le_bytes()).or(Err(FrameBuildError::FrameTooLong))?;
    }
    for address in pending_extended_addresses {
        frame.extend_from_slice(address).or(Err(FrameBuildError::FrameTooLong))?;
    }
    frame.extend_from_slice(beacon_payload).or(Err(FrameBuildError::FrameTooLong))?;
    Ok(frame)
}

/// The Association Status field of `status`.
const fn association_status_field(status: AssociationStatus) -> u8 {
    match status {
        AssociationStatus::Success => 0x00,
        AssociationStatus::PanAtCapacity => 0x01,
        AssociationStatus::PanAccessDenied => 0x02,
    }
}

/// Build an Association Response MAC command.
///
/// IEEE 802.15.4 association responses use extended source and destination
/// addresses with PAN ID compression. The child therefore remains
/// identifiable before it begins using its newly allocated short address.
///
/// # Errors
///
/// [`FrameBuildError::InvalidParameter`] for a broadcast PAN, an all-ones
/// EUI-64, or a successful association to a broadcast or reserved short
/// address.
#[inline]
pub fn build_association_response(
    sequence: u8,
    pan_id: PanId,
    coordinator_extended: &IeeeAddress,
    response: &MlmeAssociateResponse,
) -> Result<heapless::Vec<u8, 32>, FrameBuildError> {
    if pan_id == PanId::BROADCAST
        || *coordinator_extended == [0xFF; 8]
        || response.device_address == [0xFF; 8]
        || (response.status == AssociationStatus::Success && response.short_address.get() >= 0xFFF8)
    {
        return Err(FrameBuildError::InvalidParameter);
    }

    // Command, ACK request, PAN compression, extended dst + extended src.
    let frame_control = 0xCC63_u16;
    assemble(&[
        &frame_control.to_le_bytes(),
        &[sequence],
        &pan_id.get().to_le_bytes(),
        &response.device_address,
        coordinator_extended,
        // Association Response command ID.
        &[0x02],
        &response.short_address.get().to_le_bytes(),
        &[association_status_field(response.status)],
    ])
}

/// The Disassociation Reason field of `reason`.
const fn disassociate_reason_field(reason: DisassociateReason) -> u8 {
    match reason {
        DisassociateReason::CoordinatorLeave => 0x01,
        DisassociateReason::DeviceLeave => 0x02,
    }
}

/// Build a Disassociation Notification MAC command.
#[inline]
#[must_use = "the frame is only built"]
pub fn build_disassociation_notification(
    seq: u8,
    destination: &MacAddress,
    own_short: ShortAddress,
    own_extended: &IeeeAddress,
    reason: DisassociateReason,
) -> heapless::Vec<u8, 32> {
    // Without a short address the device names itself by its EUI-64.
    let (source_mode, source): (u16, heapless::Vec<u8, 8>) = if matches!(own_short.get(), 0xFFFE | 0xFFFF) {
        (FC_SRC_EXTENDED, heapless::Vec::from_array(*own_extended))
    } else {
        (FC_SRC_SHORT, heapless::Vec::from_array(own_short.get().to_le_bytes()))
    };
    // Command, ACK request, PAN ID compression.
    let frame_control = 0x0063 | dst_mode_bits(destination) | source_mode;
    // At most 23 bytes: never too long.
    assemble(&[
        &frame_control.to_le_bytes(),
        &[seq],
        &destination.pan_id().get().to_le_bytes(),
        &address_field(destination),
        &source,
        // Disassociation Notification command ID.
        &[0x03, disassociate_reason_field(reason)],
    ])
    .unwrap_or_default()
}

// ── Orphan notification / coordinator realignment ───────────────

/// Build an Orphan Notification MAC command (IEEE 802.15.4 §7.3.6).
///
/// Broadcast on the orphan scan channel with both PAN IDs set to `0xFFFF`
/// (so PAN ID compression is set), a short broadcast destination and the
/// orphan's extended address as source. No ACK is requested — the parent
/// answers with a Coordinator Realignment.
#[inline]
#[must_use = "the frame is only built"]
pub fn build_orphan_notification(seq: u8, own_extended: &IeeeAddress) -> heapless::Vec<u8, 24> {
    // Command (0b011), PAN ID compression (bit 6), dst short (0b10 << 10),
    // src extended (0b11 << 14). No ACK request: the realignment is the reply.
    let frame_control = 0xC843_u16;
    // 16 bytes: never too long.
    assemble(&[
        &frame_control.to_le_bytes(),
        &[seq],
        &PanId::BROADCAST.get().to_le_bytes(),
        &ShortAddress::BROADCAST.get().to_le_bytes(),
        own_extended,
        &[MAC_CMD_ORPHAN_NOTIFICATION],
    ])
    .unwrap_or_default()
}

/// Parse an Orphan Notification, returning the orphan's extended address.
///
/// Accepts only the normative framing: a MAC command frame with PAN ID
/// compression, a broadcast short destination in the broadcast PAN and an
/// extended source. Anything else (including a short-source "orphan", which
/// would let an unidentifiable device solicit a realignment) is rejected.
#[inline]
#[must_use = "the frame is only parsed"]
pub const fn parse_orphan_notification(data: &[u8]) -> Option<IeeeAddress> {
    let [fc0, fc1, _sequence, pan0, pan1, dst0, dst1, orphan @ .., command] = *<&[u8; 16]>::try_from(data).ok()?;
    (u16::from_le_bytes([fc0, fc1]) == 0xC843
        && u16::from_le_bytes([pan0, pan1]) == PanId::BROADCAST.get()
        && u16::from_le_bytes([dst0, dst1]) == ShortAddress::BROADCAST.get()
        && command == MAC_CMD_ORPHAN_NOTIFICATION
        && orphan != [0_u8; 8]
        && orphan != [0xFF; 8])
        .then_some(orphan)
}

/// Build a Coordinator Realignment MAC command sent in response to an Orphan
/// Notification (IEEE 802.15.4 §7.3.8).
///
/// R22 Annex D requires the Frame Version field to be zero in a Zigbee
/// coordinator realignment, which this framing satisfies.
///
/// Orphan-response framing: destination PAN `0xFFFF` with the orphan's
/// extended address, source PAN `macPANId` with this device's extended
/// address, ACK requested, no PAN ID compression. The `Short Address` field
/// carries the address the parent already holds for the orphan, which is what
/// re-attaches a restored child without a fresh association.
///
/// # Errors
///
/// [`FrameBuildError::InvalidParameter`] for a broadcast PAN, an all-ones or
/// all-zero EUI-64, a broadcast or reserved short address, an orphan that
/// would share the coordinator's short address, or a channel outside 11-26.
#[inline]
pub fn build_coordinator_realignment_orphan_response(
    seq: u8,
    pan_id: PanId,
    coordinator_short: ShortAddress,
    coordinator_extended: &IeeeAddress,
    channel: u8,
    orphan_extended: &IeeeAddress,
    orphan_short: ShortAddress,
) -> Result<heapless::Vec<u8, 32>, FrameBuildError> {
    if pan_id == PanId::BROADCAST
        || *coordinator_extended == [0xFF; 8]
        || *orphan_extended == [0xFF; 8]
        || *orphan_extended == [0x00; 8]
        || !(0x0001..=0xFFF7).contains(&orphan_short.get())
        || coordinator_short.get() >= 0xFFF8
        || orphan_short == coordinator_short
        || !(11..=26).contains(&channel)
    {
        return Err(FrameBuildError::InvalidParameter);
    }

    // Command (0b011), ACK request (bit 5), extended dst (0b11 << 10),
    // extended src (0b11 << 14). Frame version stays 0.
    let frame_control = 0xCC23_u16;
    assemble(&[
        &frame_control.to_le_bytes(),
        &[seq],
        &PanId::BROADCAST.get().to_le_bytes(),
        orphan_extended,
        &pan_id.get().to_le_bytes(),
        coordinator_extended,
        &[MAC_CMD_COORDINATOR_REALIGNMENT],
        &pan_id.get().to_le_bytes(),
        &coordinator_short.get().to_le_bytes(),
        &[channel],
        &orphan_short.get().to_le_bytes(),
    ])
}

/// Parse a Coordinator Realignment received as an orphan response.
///
/// Returns the realignment parameters together with the extended addresses of
/// the responding coordinator/router and of the realigned device, so a caller
/// can verify the frame was addressed to it before adopting the parameters.
#[inline]
#[must_use = "the frame is only parsed"]
pub const fn parse_coordinator_realignment_orphan_response(
    data: &[u8],
) -> Option<(CoordinatorRealignment, IeeeAddress, IeeeAddress)> {
    let (&[fc0, fc1, _sequence, destination_pan0, destination_pan1], addresses) = data.split_first_chunk::<5>()?;
    let (&destination, source_fields) = addresses.split_first_chunk::<8>()?;
    let (&source_pan, after_source_pan) = source_fields.split_first_chunk::<2>()?;
    let (&source, payload) = after_source_pan.split_first_chunk::<8>()?;
    let &[command, pan0, pan1, coordinator0, coordinator1, channel, short0, short1] = payload else {
        return None;
    };
    if u16::from_le_bytes([fc0, fc1]) != 0xCC23
        || u16::from_le_bytes([destination_pan0, destination_pan1]) != PanId::BROADCAST.get()
        || command != MAC_CMD_COORDINATOR_REALIGNMENT
    {
        return None;
    }
    let pan_id = PanId::new(u16::from_le_bytes([pan0, pan1]));
    let coordinator_short = ShortAddress::new(u16::from_le_bytes([coordinator0, coordinator1]));
    let short_address = ShortAddress::new(u16::from_le_bytes([short0, short1]));
    if pan_id.get() != u16::from_le_bytes(source_pan)
        || pan_id == PanId::BROADCAST
        || source == [0_u8; 8]
        || source == [0xFF; 8]
        || destination == [0_u8; 8]
        || destination == [0xFF; 8]
        || coordinator_short.get() >= 0xFFF8
        || !(0x0001..=0xFFF7).contains(&short_address.get())
        || short_address == coordinator_short
        || !(11..=26).contains(&channel)
    {
        return None;
    }
    Some((CoordinatorRealignment { channel, coordinator_short, pan_id, short_address }, source, destination))
}

/// Whether `address` names one device: neither a broadcast or reserved short
/// address nor the all-ones EUI-64.
const fn is_unicast_mac_address(address: &MacAddress) -> bool {
    match *address {
        MacAddress::Short(_, short) => short.get() < 0xFFF8,
        MacAddress::Extended(_, extended) => extended != [0xFF; 8],
        _ => false,
    }
}

/// Strictly parse an unsecured parent-side MAC command (Beacon Request,
/// Association Request, Data Request, Orphan Notification).
///
/// Accepts only the IEEE 802.15.4-2003/2006 framings Zigbee uses and rejects
/// reserved addressing modes, secured commands and malformed lengths. The
/// caller still applies its own destination filter. Shared by every
/// parent-capable backend so all of them accept exactly one framing.
#[inline]
#[must_use = "the frame is only parsed"]
pub fn parse_parent_command(data: &[u8], lqi: u8) -> Option<MacCommandEvent> {
    let &[fc0, fc1, _sequence] = data.first_chunk::<3>()?;
    let frame_control = u16::from_le_bytes([fc0, fc1]);
    // A MAC command (type 3) without security (bit 3).
    if frame_control & 0x0007 != 0x0003 || frame_control & 0x0008 != 0 {
        return None;
    }
    let frame_version = (frame_control >> 12_u8) & 0x03;
    let dst_mode = (frame_control >> 10_u8) & 0x03;
    let src_mode = (frame_control >> 14_u8) & 0x03;
    let pan_compress = frame_control & 0x0040 != 0;
    let ack_request = frame_control & 0x0020 != 0;
    // Frame version 0 or 1, reserved bits 7-9 clear, no reserved addressing
    // mode.
    if frame_version > 1 || frame_control & 0x0380 != 0 || dst_mode == 1 || src_mode == 1 {
        return None;
    }

    let payload_offset = addressing_size(frame_control).checked_add(3)?;
    let (source, destination, parsed_offset, _) = parse_mac_addresses(data);
    if parsed_offset != payload_offset {
        return None;
    }
    let (&command, parameters) = data.get(payload_offset..)?.split_first()?;

    match (command, parameters) {
        // Beacon Request: broadcast short destination, no source, no ACK.
        (0x07, &[])
            if dst_mode == 2
                && src_mode == 0
                && !pan_compress
                && !ack_request
                && destination == MacAddress::Short(PanId::BROADCAST, ShortAddress::BROADCAST) =>
        {
            Some(MacCommandEvent::BeaconRequest(MlmeBeaconRequestIndication {
                destination_address: destination,
                lqi,
                security_use: false,
            }))
        },
        // Association Request: unassociated extended source and one
        // Capability Information byte.
        (0x01, &[capability]) if matches!(dst_mode, 2 | 3) && src_mode == 3 && !pan_compress && ack_request => {
            let MacAddress::Extended(source_pan, device_address) = source else {
                return None;
            };
            if source_pan != PanId::BROADCAST
                || device_address == [0xFF; 8]
                || destination.pan_id() == PanId::BROADCAST
                || !is_unicast_mac_address(&destination)
            {
                return None;
            }
            Some(MacCommandEvent::AssociationRequest(MlmeAssociateIndication {
                device_address,
                coordinator_address: destination,
                capability_info: CapabilityInfo::from_byte(capability),
                lqi,
                security_use: false,
            }))
        },
        // Data Request: an associated short source or an extended source
        // waiting for its Association Response.
        (0x04, &[]) if matches!(dst_mode, 2 | 3) && matches!(src_mode, 2 | 3) && ack_request => {
            if !is_unicast_mac_address(&source)
                || !is_unicast_mac_address(&destination)
                || source.pan_id() != destination.pan_id()
                || destination.pan_id() == PanId::BROADCAST
            {
                return None;
            }
            Some(MacCommandEvent::DataRequest(MlmeDataRequestIndication {
                source_address: source,
                destination_address: destination,
                lqi,
                security_use: false,
                // The receive path that knows the ACK sets them.
                acked_without_frame_pending: false,
                ack_frame_pending: None,
            }))
        },
        // Orphan Notification: broadcast destination in the broadcast PAN,
        // extended source, PAN ID compression, no ACK.
        (MAC_CMD_ORPHAN_NOTIFICATION, &[]) if dst_mode == 2 && src_mode == 3 && pan_compress && !ack_request => {
            let orphan_address = parse_orphan_notification(data)?;
            Some(MacCommandEvent::OrphanNotification(MlmeOrphanIndication {
                orphan_address,
                destination_address: destination,
                lqi,
                security_use: false,
            }))
        },
        _ => None,
    }
}

/// Build a data frame without an FCS. The radio backend appends the FCS.
///
/// # Errors
///
/// [`FrameBuildError::FrameTooLong`] when the frame exceeds the 125 bytes of
/// a PSDU without its FCS.
#[inline]
pub fn build_data_frame(fields: &DataFrame<'_>) -> Result<heapless::Vec<u8, 125>, FrameBuildError> {
    // Data frame; PAN ID compression with a source address.
    let mut frame_control = 0x0001 | dst_mode_bits(fields.dst_address);
    if fields.frame_pending {
        frame_control |= 0x0010;
    }
    if fields.ack_request {
        frame_control |= 0x0020;
    }
    let short: [u8; 2];
    let source: &[u8] = match fields.src_addr_mode {
        AddressMode::None => &[],
        AddressMode::Short => {
            frame_control |= 0x0040 | FC_SRC_SHORT;
            short = fields.own_short.get().to_le_bytes();
            &short
        },
        AddressMode::Extended => {
            frame_control |= 0x0040 | FC_SRC_EXTENDED;
            fields.own_extended
        },
    };
    assemble(&[
        &frame_control.to_le_bytes(),
        &[fields.sequence],
        &fields.dst_address.pan_id().get().to_le_bytes(),
        &address_field(fields.dst_address),
        source,
        fields.payload,
    ])
}

// ── Frame parsers ───────────────────────────────────────────────

/// Length of an address in addressing mode `mode`: 2 (short), 8 (extended),
/// or 0 (none or the reserved mode 1).
const fn address_len(mode: u16) -> usize {
    match mode {
        0x02 => 2,
        0x03 => 8,
        _ => 0,
    }
}

/// The `N` bytes at `offset` of `data`.
fn read_bytes<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..)?.first_chunk::<N>().copied()
}

/// The little-endian `u16` at `offset` of `data`.
fn read_u16(data: &[u8], offset: usize) -> Option<u16> { read_bytes(data, offset).map(u16::from_le_bytes) }

/// The address in addressing mode `mode` at `offset` of `data`, in `pan`,
/// and its length; `None` without an address or past the end.
fn read_address(data: &[u8], offset: usize, mode: u16, pan: PanId) -> Option<(MacAddress, usize)> {
    match mode {
        0x02 => Some((MacAddress::Short(pan, ShortAddress::new(read_u16(data, offset)?)), 2)),
        0x03 => Some((MacAddress::Extended(pan, read_bytes(data, offset)?), 8)),
        _ => None,
    }
}

/// Calculate total addressing field size from frame control.
#[inline]
#[must_use = "the size is only computed"]
pub fn addressing_size(fc: u16) -> usize {
    let dst_len = address_len((fc >> 10_u8) & 0x03);
    let src_len = address_len((fc >> 14_u8) & 0x03);
    let pan_compress = fc & 0x0040 != 0;
    // A destination address comes with its PAN ID, a source address with its
    // own unless PAN ID compression shares the destination's.
    let dst_pan_len = if dst_len == 0 { 0 } else { 2 };
    let src_pan_len = if src_len == 0 || pan_compress { 0 } else { 2 };
    [dst_pan_len, dst_len, src_pan_len, src_len].into_iter().sum()
}

/// Parse source address from raw MAC frame.
#[inline]
#[must_use = "the address is only parsed"]
pub fn parse_source_address(data: &[u8], fc: u16) -> Option<MacAddress> {
    let dst_mode = (fc >> 10_u8) & 0x03;
    let src_mode = (fc >> 14_u8) & 0x03;
    let pan_compress = fc & 0x0040 != 0;

    let mut offset = 3_usize;
    let dst_pan = if dst_mode >= 2
        && let Some(pan) = read_u16(data, offset)
    {
        offset = offset.strict_add(2);
        Some(pan)
    } else {
        None
    };
    offset = offset.strict_add(address_len(dst_mode));

    let src_pan = if !pan_compress
        && src_mode >= 2
        && let Some(pan) = read_u16(data, offset)
    {
        offset = offset.strict_add(2);
        pan
    } else {
        dst_pan.unwrap_or(0xFFFF)
    };

    read_address(data, offset, src_mode, PanId::new(src_pan)).map(|(address, _)| address)
}

/// Parse destination address from raw MAC frame.
#[inline]
#[must_use = "the address is only parsed"]
pub fn parse_dest_address(data: &[u8], fc: u16) -> Option<MacAddress> {
    let pan = PanId::new(read_u16(data, 3)?);
    read_address(data, 5, (fc >> 10_u8) & 0x03, pan).map(|(address, _)| address)
}

/// Parse a Zigbee beacon payload from its first 15 bytes (bytes past the end
/// of `data` read as zero).
#[inline]
#[must_use = "the payload is only parsed"]
pub fn parse_zigbee_beacon(data: &[u8]) -> ZigbeeBeaconPayload {
    let mut bytes = [0_u8; 15];
    for (byte, received) in bytes.iter_mut().zip(data) {
        *byte = *received;
    }
    let [protocol_id, nwk_info0, nwk_info1, extended_pan_id @ .., tx_offset0, tx_offset1, tx_offset2, update_id] =
        bytes;

    ZigbeeBeaconPayload {
        protocol_id,
        // NWK information, bits 0-3, 4-7, 10, 11-14 and 15.
        stack_profile: nwk_info0 & 0x0F,
        protocol_version: nwk_info0 >> 4_u8,
        router_capacity: nwk_info1 & 0x04 != 0,
        device_depth: (nwk_info1 >> 3_u8) & 0x0F,
        end_device_capacity: nwk_info1 & 0x80 != 0,
        extended_pan_id,
        tx_offset: [tx_offset0, tx_offset1, tx_offset2],
        update_id,
    }
}

/// Parse a beacon frame into a [`PanDescriptor`].
///
/// Handles both MAC-only beacons and full Zigbee beacon payloads.
#[inline]
#[must_use = "the frame is only parsed"]
pub fn parse_beacon(channel: u8, data: &[u8], lqi: u8) -> Option<PanDescriptor> {
    if data.len() < 11 {
        return None;
    }
    let fc = read_u16(data, 0)?;
    if fc & 0x07 != 0x00 {
        return None; // Not a beacon frame
    }
    let coord_address = parse_source_address(data, fc)?;
    let superframe = data.get(addressing_size(fc).strict_add(3)..)?;
    if superframe.len() < 4 {
        return None;
    }
    let (&superframe_raw, gts) = superframe.split_first_chunk::<2>()?;
    let (&gts_spec, gts_list) = gts.split_first()?;
    // GTS Directions and three bytes per GTS descriptor.
    let gts_count = usize::from(gts_spec & 0x07);
    let gts_len = if gts_count == 0 { 0 } else { gts_count.strict_mul(3).strict_add(1) };
    let (&pending_spec, pending_lists) = gts_list.get(gts_len..)?.split_first()?;
    let short_pending = usize::from(pending_spec & 0x07);
    let extended_pending = usize::from((pending_spec >> 4_u8) & 0x07);
    let zigbee_data = pending_lists.get(short_pending.strict_mul(2).strict_add(extended_pending.strict_mul(8))..)?;
    if zigbee_data.len() < 15 {
        return None;
    }
    let zigbee_beacon = parse_zigbee_beacon(zigbee_data);

    Some(PanDescriptor {
        coord_address,
        channel,
        superframe_spec: SuperframeSpec::from_raw(u16::from_le_bytes(superframe_raw)),
        lqi,
        security_use: false,
        zigbee_beacon,
    })
}

/// Parse full MAC addresses from a raw frame.
///
/// Returns `(src_address, dst_address, payload_offset, security_bit)`.
#[inline]
#[must_use = "the addresses are only parsed"]
pub fn parse_mac_addresses(data: &[u8]) -> (MacAddress, MacAddress, usize, bool) {
    let default_addr = MacAddress::Short(PanId::new(0xFFFF), ShortAddress::new(0xFFFF));
    let Some(fc) = data.get(..3).and_then(|header| read_u16(header, 0)) else {
        return (default_addr, default_addr, 0, false);
    };
    let security = fc & 0x0008 != 0;
    let pan_compress = fc & 0x0040 != 0;
    let dst_mode = (fc >> 10_u8) & 0x03;
    let src_mode = (fc >> 14_u8) & 0x03;

    let mut offset = 3_usize;

    let dst_pan = if dst_mode > 0
        && let Some(pan) = read_u16(data, offset)
    {
        offset = offset.strict_add(2);
        PanId::new(pan)
    } else {
        PanId::new(0xFFFF)
    };

    let dst_address = if let Some((address, len)) = read_address(data, offset, dst_mode, dst_pan) {
        offset = offset.strict_add(len);
        address
    } else {
        default_addr
    };

    let src_pan = if src_mode > 0
        && !pan_compress
        && let Some(pan) = read_u16(data, offset)
    {
        offset = offset.strict_add(2);
        PanId::new(pan)
    } else {
        dst_pan
    };

    let src_address = if let Some((address, len)) = read_address(data, offset, src_mode, src_pan) {
        offset = offset.strict_add(len);
        address
    } else {
        MacAddress::Short(src_pan, ShortAddress::new(0xFFFF))
    };

    (src_address, dst_address, offset, security)
}

/// Parse an Association Response from a MAC command frame.
///
/// Returns `(assigned_short_address, status_byte)` if valid.
#[inline]
#[must_use = "the frame is only parsed"]
pub fn parse_association_response(data: &[u8]) -> Option<(ShortAddress, u8)> {
    if data.len() < 5 {
        return None;
    }
    let fc = read_u16(data, 0)?;
    if fc & 0x07 != 0x03 {
        return None; // Not a command frame
    }

    let dst_mode = (fc >> 10_u8) & 0x03;
    let src_mode = (fc >> 14_u8) & 0x03;
    let pan_compress = fc & 0x0040 != 0;
    let dst_pan_len = if dst_mode > 0 { 2 } else { 0 };
    let src_pan_len = if src_mode > 0 && !pan_compress { 2 } else { 0 };
    let offset: usize = [3, dst_pan_len, address_len(dst_mode), src_pan_len, address_len(src_mode)].into_iter().sum();

    let [command, short0, short1, status] = read_bytes(data, offset)?;
    // Association Response command ID.
    (command == 0x02).then_some((ShortAddress::new(u16::from_le_bytes([short0, short1])), status))
}

/// Return the sequence number if `data` is an IEEE 802.15.4 ACK frame.
#[inline]
#[must_use = "the sequence number is only read"]
pub const fn ack_sequence(data: &[u8]) -> Option<u8> {
    let &[fc0, _, sequence] = data.first_chunk::<3>()?;
    (fc0 & 0x07 == 0x02).then_some(sequence)
}

/// Return `(sequence, frame_pending)` if `data` is an IEEE 802.15.4 ACK frame.
///
/// An ACK carries no addresses, so the sequence number is the only way to tell
/// our acknowledgement apart from one that another pair of nodes exchanged on
/// the same channel. The frame-pending bit is what a sleepy end device reads
/// after a Data Request to learn whether the parent has traffic buffered for
/// it.
#[inline]
#[must_use = "the ACK is only read"]
pub fn ack_info(data: &[u8]) -> Option<(u8, bool)> {
    let sequence = ack_sequence(data)?;
    Some((sequence, data.first()? & 0x10 != 0))
}

/// Decide whether a received frame is addressed to this node.
///
/// This mirrors IEEE 802.15.4-2015 §6.7.2 third-level filtering and must agree
/// with whatever the radio's hardware address filter is programmed with —
/// otherwise the hardware acknowledges frames software then throws away (or,
/// worse, software accepts frames the hardware never acknowledged).
///
/// `our_short` is `0xFFFF` while unassociated. The only IEEE 802.15.4 MAC
/// short broadcast destination is `0xFFFF`; Zigbee values `0xFFFC` and
/// `0xFFFD` belong in the decoded NWK header, not the MAC destination field.
/// An unassociated node (`our_pan == 0xFFFF`) accepts any PAN so that the
/// extended-address Association Response and Transport-Key can be received.
#[inline]
#[must_use = "the decision is only computed"]
pub fn frame_is_for_us(dst: &MacAddress, our_pan: PanId, our_short: ShortAddress, our_extended: &IeeeAddress) -> bool {
    let pan_ok = |pan: PanId| pan.get() == our_pan.get() || pan.get() == 0xFFFF || our_pan.get() == 0xFFFF;
    match *dst {
        MacAddress::Short(pan, addr) => {
            pan_ok(pan) && (addr.get() == 0xFFFF || (our_short.get() != 0xFFFF && addr.get() == our_short.get()))
        },
        MacAddress::Extended(pan, addr) => pan_ok(pan) && addr == *our_extended,
        _ => false,
    }
}

/// Decide whether `dst` is a unicast destination naming this node exactly.
///
/// Unlike [`frame_is_for_us`] this rejects the broadcast short address. It is
/// the filter a software-acknowledging MAC must pass before transmitting an
/// ACK (IEEE 802.15.4-2015 §6.7.4.1: broadcast frames are never acknowledged,
/// and frames for somebody else must not be acknowledged on their behalf).
/// While unassociated (`our_pan == 0xFFFF`) the PAN check is relaxed for the
/// extended destination so the Association Response can still be acknowledged.
#[inline]
#[must_use = "the decision is only computed"]
pub const fn is_exact_destination(
    dst: &MacAddress,
    our_pan: PanId,
    our_short: ShortAddress,
    our_extended: &IeeeAddress,
) -> bool {
    match *dst {
        MacAddress::Short(pan, addr) => {
            our_short.get() < 0xFFFE && addr.get() == our_short.get() && pan.get() == our_pan.get()
        },
        MacAddress::Extended(pan, addr) => {
            addr == *our_extended && (pan.get() == our_pan.get() || our_pan.get() == 0xFFFF)
        },
        _ => false,
    }
}

/// Return the sequence number to acknowledge if `data` is a received MAC
/// frame that this node must ACK in software.
///
/// Only data and MAC command frames with the Acknowledgment Request bit set
/// and an exact unicast destination for this node qualify; beacons, ACKs,
/// broadcasts and frames addressed to other nodes return `None`.
#[inline]
#[must_use = "the sequence number is only read"]
pub fn software_ack_sequence(
    data: &[u8],
    our_pan: PanId,
    our_short: ShortAddress,
    our_extended: &IeeeAddress,
) -> Option<u8> {
    let &[fc0, fc1, sequence] = data.first_chunk::<3>()?;
    let fc = u16::from_le_bytes([fc0, fc1]);
    // A data (1) or MAC command (3) frame with the ACK request (bit 5).
    if !matches!(fc & 0x07, 0x01 | 0x03) || fc & 0x0020 == 0 {
        return None;
    }
    let dst = parse_dest_address(data, fc)?;
    is_exact_destination(&dst, our_pan, our_short, our_extended).then_some(sequence)
}

/// Decide whether `data` is the parent's indirect data frame answering our
/// Data Request.
///
/// After a frame-pending ACK only a data frame whose destination names this
/// node exactly and whose source is the coordinator (`macCoordShortAddress`
/// in our PAN, or a configured `macCoordExtendedAddress`) completes the poll.
/// Broadcasts and frames overheard from other nodes must be handled through
/// the normal receive path; callers that wrap a poll result as "from the
/// parent" would otherwise misattribute them.
#[inline]
#[must_use = "the decision is only computed"]
pub fn is_parent_poll_response(
    data: &[u8],
    our_pan: PanId,
    our_short: ShortAddress,
    our_extended: &IeeeAddress,
    coord_short: ShortAddress,
    coord_extended: &IeeeAddress,
) -> bool {
    let Some(&[fc0, fc1, _]) = data.first_chunk::<3>() else {
        return false;
    };
    let fc = u16::from_le_bytes([fc0, fc1]);
    if fc & 0x07 != 0x01 || data.len() < addressing_size(fc).strict_add(3) {
        return false;
    }
    let (Some(dst), Some(src)) = (parse_dest_address(data, fc), parse_source_address(data, fc)) else {
        return false;
    };
    if !is_exact_destination(&dst, our_pan, our_short, our_extended) {
        return false;
    }
    match src {
        MacAddress::Short(pan, addr) => pan == our_pan && addr.get() < 0xFFF8 && addr == coord_short,
        MacAddress::Extended(_, addr) => *coord_extended != [0; 8] && addr == *coord_extended,
        _ => false,
    }
}

/// Build an Imm-Ack frame (FCS excluded) for `sequence`.
#[inline]
#[must_use = "the frame is only built"]
pub const fn build_ack(sequence: u8, frame_pending: bool) -> [u8; 3] {
    [if frame_pending { 0x12 } else { 0x02 }, 0x00, sequence]
}

/// Choose an unslotted CSMA-CA backoff in `0..2^be` unit periods.
///
/// `random` must come from an entropy source (hardware RNG or [`BackoffRng`]);
/// a deterministic function of the sequence number makes colliding neighbours
/// pick the same slot again. `be` is clamped to 8 (IEEE maximum `macMaxBE`).
#[inline]
#[must_use = "the backoff is only computed"]
pub const fn csma_backoff_slots(random: u32, be: u8) -> u16 {
    let slots = 1_u16.unbounded_shl(be.min(8).widen()).wrapping_sub(1);
    let random_low: u16 = random.truncate();
    random_low & slots
}

/// Convert an EUI-64 into the big-endian word expected by radio drivers that
/// take the extended address as a `u64`.
///
/// [`IeeeAddress`] holds the bytes in the order the MAC writes them into the
/// addressing fields (IEEE 802.15.4 transmits extended addresses
/// least-significant octet first). `esp-radio`'s `Config::ext_addr` is fed to
/// the hardware through `u64::to_be_bytes()`, so the round-trip only preserves
/// the on-air ordering if the word is built with `from_be_bytes`.
#[inline]
#[must_use = "the word is only computed"]
pub const fn ieee_address_as_be_word(address: &IeeeAddress) -> u64 { u64::from_be_bytes(*address) }

#[cfg(test)]
mod tests {
    use super::*;
    use core::array::from_fn;

    const CHILD_EUI: IeeeAddress = [0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8];
    const ORPHAN_IEEE: IeeeAddress = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    const PARENT_IEEE: IeeeAddress = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7];
    const PARENT_PAN: PanId = PanId::new(0x1234);

    #[test]
    fn association_request_uses_unassociated_source_pan() {
        let frame = build_association_request(
            0x42,
            &MacAddress::Short(PanId::new(0x5A3C), ShortAddress::new(0x0000)),
            &[0x29, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02],
            &CapabilityInfo::new().with_allocate_address(true),
        );

        assert_eq!(frame.as_slice(), [
            0x23, 0xC8, 0x42, 0x3C, 0x5A, 0x00, 0x00, 0xFF, 0xFF, 0x29, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02, 0x01,
            0x80,
        ]);
    }

    #[test]
    fn nonbeacon_beacon_encodes_superframe_gts_and_pending_addresses() {
        let frame = assert_ok!(build_nonbeacon_beacon(
            0x21,
            &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x0001)),
            false,
            true,
            &[ShortAddress::new(0x3344)],
            &[[1, 2, 3, 4, 5, 6, 7, 8]],
            &[0xAA, 0xBB],
        ));

        assert_eq!(frame.as_slice(), [
            0x00, 0x80, 0x21, 0x34, 0x12, 0x01, 0x00, // MHR
            0xFF, 0x8F, // BO=SO=CAP=15, association permitted
            0x00, // no GTS
            0x11, // one short + one extended pending address
            0x44, 0x33, 1, 2, 3, 4, 5, 6, 7, 8, 0xAA, 0xBB,
        ]);
    }

    #[test]
    fn nonbeacon_beacon_rejects_oversize_pending_payload() {
        let pending = [ShortAddress::new(1); MAX_BEACON_PENDING_ADDRESSES];
        let payload = [0_u8; 110];
        assert_eq!(
            build_nonbeacon_beacon(
                0,
                &MacAddress::Short(PanId::new(1), ShortAddress::new(1)),
                false,
                false,
                &pending,
                &[],
                &payload,
            ),
            Err(FrameBuildError::FrameTooLong)
        );
    }

    #[test]
    fn association_response_uses_extended_child_and_parent_addresses() {
        let response = MlmeAssociateResponse {
            device_address: [1, 2, 3, 4, 5, 6, 7, 8],
            short_address:  ShortAddress::new(0x3344),
            status:         AssociationStatus::Success,
        };
        let frame =
            assert_ok!(build_association_response(0x22, PanId::new(0x1234), &[8, 7, 6, 5, 4, 3, 2, 1], &response));

        assert_eq!(frame.as_slice(), [
            0x63, 0xCC, 0x22, 0x34, 0x12, // MHR
            1, 2, 3, 4, 5, 6, 7, 8, // the child's EUI-64
            8, 7, 6, 5, 4, 3, 2, 1, // the parent's EUI-64
            0x02, 0x44, 0x33, 0x00, // Association Response, 0x3344, success
        ]);
        assert_eq!(parse_association_response(&frame), Some((ShortAddress::new(0x3344), 0)));
    }

    #[test]
    fn data_request_uses_coordinator_address_mode() {
        let own_ieee = [1, 2, 3, 4, 5, 6, 7, 8];
        let short =
            build_data_request(0x22, &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)), &own_ieee);
        assert_eq!(short.first_chunk::<3>(), Some(&[0x63, 0xC8, 0x22]));

        let extended = build_data_request(0x23, &MacAddress::Extended(PanId::new(0x1234), [9; 8]), &own_ieee);
        assert_eq!(extended.first_chunk::<3>(), Some(&[0x63, 0xCC, 0x23]));
    }

    #[test]
    fn disassociation_notification_uses_assigned_short_source() {
        let frame = build_disassociation_notification(
            0x24,
            &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x0000)),
            ShortAddress::new(0x5678),
            &[1; 8],
            DisassociateReason::DeviceLeave,
        );
        assert_eq!(frame.as_slice(), [0x63, 0x88, 0x24, 0x34, 0x12, 0x00, 0x00, 0x78, 0x56, 0x03, 0x02]);
    }

    #[test]
    fn builds_short_to_short_data_frame() {
        let frame = assert_ok!(build_data_frame(&DataFrame {
            ack_request:   true,
            dst_address:   &MacAddress::Short(PanId::new(0xABCD), ShortAddress::new(0x1122)),
            frame_pending: false,
            own_extended:  &[0; 8],
            own_short:     ShortAddress::new(0x3344),
            payload:       &[0xAA, 0xBB],
            sequence:      0x42,
            src_addr_mode: AddressMode::Short,
        }));

        assert_eq!(frame.as_slice(), [0x61, 0x88, 0x42, 0xCD, 0xAB, 0x22, 0x11, 0x44, 0x33, 0xAA, 0xBB]);
    }

    #[test]
    fn data_frame_can_advertise_more_pending_data() {
        let frame = assert_ok!(build_data_frame(&DataFrame {
            ack_request:   true,
            dst_address:   &MacAddress::Short(PanId::new(0xABCD), ShortAddress::new(0x1122)),
            frame_pending: true,
            own_extended:  &[0; 8],
            own_short:     ShortAddress::new(0x3344),
            payload:       &[0xAA],
            sequence:      0x43,
            src_addr_mode: AddressMode::Short,
        }));

        assert_ne!(assert_some!(frame.first()) & 0x10, 0);
    }

    #[test]
    fn rejects_data_frame_larger_than_psdu_without_fcs() {
        let payload = [0_u8; 117];
        assert_eq!(
            build_data_frame(&DataFrame {
                ack_request:   false,
                dst_address:   &MacAddress::Short(PanId::new(1), ShortAddress::new(2)),
                frame_pending: false,
                own_extended:  &[0; 8],
                own_short:     ShortAddress::new(1),
                payload:       &payload,
                sequence:      0,
                src_addr_mode: AddressMode::Short,
            }),
            Err(FrameBuildError::FrameTooLong)
        );
    }

    #[test]
    fn rejects_truncated_association_response() {
        let truncated = [0x63, 0x88, 0x01, 0x34, 0x12, 0x78, 0x56, 0x9A, 0xBC, 0x02, 0x44, 0x33];
        assert_eq!(parse_association_response(&truncated), None);
    }

    #[test]
    fn parses_full_zigbee_beacon_at_correct_payload_offset() {
        let frame = [
            0x00, 0x80, 0x55, // beacon + sequence
            0x3C, 0x5A, 0x4B, 0x3C, // source PAN and coordinator
            0xFF, 0xCF, // superframe
            0x00, // no GTS
            0x00, // no pending addresses
            0x00, // Zigbee protocol ID
            0x22, 0x84, // stack/profile/version/capacities
            1, 2, 3, 4, 5, 6, 7, 8, // extended PAN ID
            0, 0, 0,    // TX offset
            0x09, // update ID
        ];
        let descriptor = assert_some!(parse_beacon(15, &frame, 200));
        assert_eq!(descriptor.coord_address, MacAddress::Short(PanId::new(0x5A3C), ShortAddress::new(0x3C4B)));
        assert_eq!(descriptor.zigbee_beacon.protocol_id, 0);
        assert_eq!(descriptor.zigbee_beacon.stack_profile, 2);
        assert_eq!(descriptor.zigbee_beacon.protocol_version, 2);
        assert_eq!(descriptor.zigbee_beacon.extended_pan_id, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(descriptor.zigbee_beacon.update_id, 9);
    }

    // The ACK detection gives the same answers in a const context.
    const _: () = assert!(
        matches!(ack_sequence(&[0x02, 0x00, 0x42]), Some(0x42))
            && ack_sequence(&[0x61, 0x88, 0x42, 0x34, 0x12]).is_none()
            && ack_sequence(&[0x02, 0x00]).is_none(),
        "an ACK is told from other frames differently at compile time"
    );

    #[test]
    fn ack_frames_are_detected_by_sequence() {
        // FCF 0x0200 = ACK, sequence 0x42
        assert_eq!(ack_sequence(&[0x02, 0x00, 0x42]), Some(0x42));
        // Data frame must never be mistaken for an ACK
        assert_eq!(ack_sequence(&[0x61, 0x88, 0x42, 0x34, 0x12]), None);
        assert_eq!(ack_sequence(&[0x02, 0x00]), None);
    }

    #[test]
    fn ack_frame_pending_bit_is_read_with_the_sequence_number() {
        // FCF 0x0200: ACK, no frame pending.
        assert_eq!(ack_info(&[0x02, 0x00, 0x42]), Some((0x42, false)));
        // FCF 0x0212: ACK with the frame-pending bit set — the parent has data
        // buffered for us and we must keep listening.
        assert_eq!(ack_info(&[0x12, 0x00, 0x42]), Some((0x42, true)));
        // A data frame with the same bit set is not an ACK.
        assert_eq!(ack_info(&[0x61, 0x88, 0x42, 0x34, 0x12]), None);
    }

    #[test]
    fn address_filter_accepts_our_unicast_and_broadcasts() {
        let our_pan = PanId::new(0x5A3C);
        let our_short = ShortAddress::new(0x2E71);
        let our_ieee: IeeeAddress = [0x62, 0x55, 0xF9, 0xFF, 0xFE, 0x0A, 0x0B, 0x0C];

        for accepted in [
            MacAddress::Short(our_pan, our_short),
            MacAddress::Short(our_pan, ShortAddress::new(0xFFFF)),
            MacAddress::Short(PanId::new(0xFFFF), ShortAddress::new(0xFFFF)),
            // Transport-Key and Association Response are IEEE addressed —
            // these are the frames that used to require promiscuous mode.
            MacAddress::Extended(our_pan, our_ieee),
        ] {
            assert!(frame_is_for_us(&accepted, our_pan, our_short, &our_ieee), "{accepted:?} must be accepted");
        }

        for rejected in [
            MacAddress::Short(our_pan, ShortAddress::new(0x3F1A)),
            // These are Zigbee NWK broadcasts, not MAC broadcasts.
            MacAddress::Short(our_pan, ShortAddress::new(0xFFFD)),
            MacAddress::Short(our_pan, ShortAddress::new(0xFFFC)),
            MacAddress::Short(PanId::new(0x1234), our_short),
            MacAddress::Extended(our_pan, [0; 8]),
        ] {
            assert!(!frame_is_for_us(&rejected, our_pan, our_short, &our_ieee), "{rejected:?} must be rejected");
        }
    }

    #[test]
    fn unassociated_node_does_not_claim_short_broadcast_as_unicast() {
        let our_ieee: IeeeAddress = [0x62, 0x55, 0xF9, 0xFF, 0xFE, 0x0A, 0x0B, 0x0C];
        // While unassociated macShortAddress is 0xFFFF; that must not turn
        // every 0xFFFF-addressed frame into a "unicast for us" match, and the
        // IEEE-addressed association response must still be accepted.
        assert!(frame_is_for_us(
            &MacAddress::Extended(PanId::new(0x5A3C), our_ieee),
            PanId::new(0xFFFF),
            ShortAddress::new(0xFFFF),
            &our_ieee,
        ));
        assert!(!frame_is_for_us(
            &MacAddress::Short(PanId::new(0x5A3C), ShortAddress::new(0x0001)),
            PanId::new(0xFFFF),
            ShortAddress::new(0xFFFF),
            &our_ieee,
        ));
    }

    #[test]
    fn hardware_filter_word_round_trips_to_on_air_order() {
        // The MAC writes IeeeAddress verbatim into the addressing fields, and
        // esp-radio hands Config::ext_addr to the radio via to_be_bytes(), so
        // the two must be identical byte sequences.
        let ieee: IeeeAddress = [0x62, 0x55, 0xF9, 0xFF, 0xFE, 0x0A, 0x0B, 0x0C];
        assert_eq!(ieee_address_as_be_word(&ieee).to_be_bytes(), ieee);

        let request = build_association_request(
            0x01,
            &MacAddress::Short(PanId::new(0x5A3C), ShortAddress::new(0x0000)),
            &ieee,
            &CapabilityInfo::default(),
        );
        assert_eq!(
            request.get(9..17),
            Some(ieee_address_as_be_word(&ieee).to_be_bytes().as_slice()),
            "hardware filter must be programmed with the bytes we transmit"
        );
    }

    // ── Orphan notification / coordinator realignment ───────────

    #[test]
    fn orphan_notification_matches_the_ieee_802_15_4_golden_frame() {
        // IEEE 802.15.4 §7.3.6: FC = command | PAN ID compression | short dst
        // | extended src = 0xC803, broadcast PAN and short destination, then
        // the orphan's extended address and command id 0x06.
        let frame = build_orphan_notification(0x5A, &ORPHAN_IEEE);
        assert_eq!(frame.as_slice(), &[
            0x43, 0xC8, // frame control (0xC843)
            0x5A, // sequence number
            0xFF, 0xFF, // destination PAN = 0xFFFF
            0xFF, 0xFF, // destination address = 0xFFFF
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // source IEEE
            0x06, // Orphan Notification
        ]);
        assert_eq!(parse_orphan_notification(&frame), Some(ORPHAN_IEEE));
    }

    #[test]
    fn orphan_notification_parser_rejects_non_normative_framing() {
        let good: [u8; 16] = assert_ok!(build_orphan_notification(1, &ORPHAN_IEEE).as_slice().try_into());

        // A short source cannot identify an orphan.
        let mut short_source = good;
        short_source[1] = 0x88; // src mode 0b10
        assert_eq!(parse_orphan_notification(&short_source), None);

        // Unicast destination is not an orphan notification.
        let mut unicast = good;
        unicast[5] = 0x34;
        unicast[6] = 0x12;
        assert_eq!(parse_orphan_notification(&unicast), None);

        // Wrong command identifier.
        let mut wrong_command = good;
        wrong_command[15] = 0x07;
        assert_eq!(parse_orphan_notification(&wrong_command), None);

        // Without PAN ID compression the addressing layout differs.
        let mut no_compression = good;
        no_compression[0] = 0x03;
        assert_eq!(parse_orphan_notification(&no_compression), None);

        // A data frame is not a command frame, and a truncated frame is not a
        // frame at all.
        let mut data_frame = good;
        data_frame[0] = 0x01;
        assert_eq!(parse_orphan_notification(&data_frame), None);
        assert_eq!(parse_orphan_notification(&good[..15]), None);

        // An all-zero / broadcast "orphan" identity is not a device.
        let mut zero_orphan = good;
        zero_orphan[7..15].copy_from_slice(&[0_u8; 8]);
        assert_eq!(parse_orphan_notification(&zero_orphan), None);
    }

    #[test]
    fn coordinator_realignment_matches_the_ieee_802_15_4_golden_frame() {
        // IEEE 802.15.4 §7.3.8 orphan response: FC = command | ACK request |
        // extended dst | extended src = 0xCC23 (frame version 0, as R22
        // Annex D requires), destination PAN 0xFFFF with the orphan's IEEE,
        // source PAN = macPANId with the parent's IEEE, then the payload.
        let frame = assert_ok!(build_coordinator_realignment_orphan_response(
            0x7E,
            PanId::new(0x1A62),
            ShortAddress::new(0x0000),
            &PARENT_IEEE,
            15,
            &ORPHAN_IEEE,
            ShortAddress::new(0x89AB),
        ));
        assert_eq!(frame.as_slice(), &[
            0x23, 0xCC, // frame control
            0x7E, // sequence number
            0xFF, 0xFF, // destination PAN = 0xFFFF
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // orphan IEEE
            0x62, 0x1A, // source PAN = macPANId
            0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, // parent IEEE
            0x08, // Coordinator Realignment
            0x62, 0x1A, // PAN identifier
            0x00, 0x00, // coordinator short address
            0x0F, // logical channel
            0xAB, 0x89, // realigned device short address
        ]);
        let frame_control = u16::from_le_bytes(*assert_some!(frame.first_chunk::<2>()));
        assert_eq!((frame_control >> 12_u8) & 0x03, 0, "frame version must be 0");

        let (realignment, source, destination) = assert_some!(parse_coordinator_realignment_orphan_response(&frame));
        assert_eq!(realignment.pan_id, PanId::new(0x1A62));
        assert_eq!(realignment.coordinator_short, ShortAddress::new(0x0000));
        assert_eq!(realignment.channel, 15);
        assert_eq!(realignment.short_address, ShortAddress::new(0x89AB));
        assert_eq!(source, PARENT_IEEE);
        assert_eq!(destination, ORPHAN_IEEE);
    }

    #[test]
    fn coordinator_realignment_rejects_unusable_parameters() {
        let build = |pan: PanId, coord: ShortAddress, channel: u8, short: ShortAddress| {
            build_coordinator_realignment_orphan_response(0, pan, coord, &PARENT_IEEE, channel, &ORPHAN_IEEE, short)
        };
        // Broadcast PAN is never a real network.
        assert_eq!(
            build(PanId::BROADCAST, ShortAddress::new(0), 15, ShortAddress::new(2)),
            Err(FrameBuildError::InvalidParameter)
        );
        // A realigned device must get a usable unicast address.
        for short in [0x0000_u16, 0xFFFE, 0xFFFF] {
            assert_eq!(
                build(PanId::new(1), ShortAddress::new(0), 15, ShortAddress::new(short)),
                Err(FrameBuildError::InvalidParameter)
            );
        }
        // The parent may not hand the orphan its own address.
        assert_eq!(
            build(PanId::new(1), ShortAddress::new(0x1234), 15, ShortAddress::new(0x1234)),
            Err(FrameBuildError::InvalidParameter)
        );
        // Channels outside the 2.4 GHz page-0 range are not operable.
        for channel in [0_u8, 10, 27] {
            assert_eq!(
                build(PanId::new(1), ShortAddress::new(0), channel, ShortAddress::new(2)),
                Err(FrameBuildError::InvalidParameter)
            );
        }
    }

    #[test]
    fn coordinator_realignment_parser_rejects_a_pan_id_mismatch() {
        let built = assert_ok!(build_coordinator_realignment_orphan_response(
            0,
            PanId::new(0x1A62),
            ShortAddress::new(0x0000),
            &PARENT_IEEE,
            15,
            &ORPHAN_IEEE,
            ShortAddress::new(0x89AB),
        ));
        let mut frame: [u8; 31] = assert_ok!(built.as_slice().try_into());
        // Payload PAN identifier no longer matches the MHR source PAN.
        frame[24] = 0x63;
        assert_eq!(parse_coordinator_realignment_orphan_response(&frame), None);
    }

    #[test]
    fn orphan_and_realignment_parsers_reject_non_r22_frame_control_and_trailing_data() {
        let orphan: [u8; 16] = assert_ok!(build_orphan_notification(1, &ORPHAN_IEEE).as_slice().try_into());
        let mut secured_orphan = orphan;
        secured_orphan[0] |= 0x08;
        assert_eq!(parse_orphan_notification(&secured_orphan), None);
        let mut versioned_orphan = orphan;
        versioned_orphan[1] |= 0x10;
        assert_eq!(parse_orphan_notification(&versioned_orphan), None);
        let mut extended_orphan = [0_u8; 17];
        extended_orphan[..16].copy_from_slice(&orphan);
        assert_eq!(parse_orphan_notification(&extended_orphan), None);

        let built = assert_ok!(build_coordinator_realignment_orphan_response(
            0,
            PanId::new(0x1A62),
            ShortAddress::new(0),
            &PARENT_IEEE,
            15,
            &ORPHAN_IEEE,
            ShortAddress::new(0x89AB),
        ));
        let realignment: [u8; 31] = assert_ok!(built.as_slice().try_into());
        let mut versioned_realignment = realignment;
        versioned_realignment[1] |= 0x10;
        assert_eq!(parse_coordinator_realignment_orphan_response(&versioned_realignment), None);
        let mut wrong_destination_pan = realignment;
        wrong_destination_pan[3] = 0x34;
        wrong_destination_pan[4] = 0x12;
        assert_eq!(parse_coordinator_realignment_orphan_response(&wrong_destination_pan), None);
        let mut extended_realignment = [0_u8; 32];
        extended_realignment[..31].copy_from_slice(&realignment);
        assert_eq!(parse_coordinator_realignment_orphan_response(&extended_realignment), None);
    }

    #[test]
    fn software_ack_only_for_exact_unicast_ack_request() {
        let ext = [1, 2, 3, 4, 5, 6, 7, 8];
        let pan = PanId::new(0x1234);
        let short = ShortAddress::new(0x5678);
        // Data, AR, PAN compression, short dst/src.
        let unicast = [0x61, 0x88, 0x42, 0x34, 0x12, 0x78, 0x56, 0x00, 0x00, 0xAA];
        assert_eq!(software_ack_sequence(&unicast, pan, short, &ext), Some(0x42));

        // Same frame to another node: never ACK on its behalf.
        let mut other = unicast;
        other[5] = 0x79;
        assert_eq!(software_ack_sequence(&other, pan, short, &ext), None);

        // Wrong PAN.
        let mut wrong_pan = unicast;
        wrong_pan[3] = 0x35;
        assert_eq!(software_ack_sequence(&wrong_pan, pan, short, &ext), None);

        // Broadcast (even with AR erroneously set) is never acknowledged.
        let mut broadcast = unicast;
        broadcast[5] = 0xFF;
        broadcast[6] = 0xFF;
        assert_eq!(software_ack_sequence(&broadcast, pan, short, &ext), None);

        // No AR bit.
        let mut no_ar = unicast;
        no_ar[0] = 0x41;
        assert_eq!(software_ack_sequence(&no_ar, pan, short, &ext), None);

        // Unassigned short address never matches.
        assert_eq!(software_ack_sequence(&unicast, pan, ShortAddress::new(0xFFFF), &ext), None);

        // ACK frames themselves are never acknowledged.
        assert_eq!(software_ack_sequence(&[0x02, 0x00, 0x42], pan, short, &ext), None);
    }

    #[test]
    fn software_ack_accepts_extended_association_response_while_unassociated() {
        let ext = [1, 2, 3, 4, 5, 6, 7, 8];
        let response = assert_ok!(build_association_response(
            0x22,
            PanId::new(0x1234),
            &[8, 7, 6, 5, 4, 3, 2, 1],
            &MlmeAssociateResponse {
                device_address: ext,
                short_address:  ShortAddress::new(0x3344),
                status:         AssociationStatus::Success,
            }
        ));
        assert_eq!(software_ack_sequence(&response, PanId::new(0xFFFF), ShortAddress::new(0xFFFF), &ext), Some(0x22));
        assert_eq!(software_ack_sequence(&response, PanId::new(0xFFFF), ShortAddress::new(0xFFFF), &[9; 8]), None);
    }

    #[test]
    fn ack_builder_round_trips_through_ack_info() {
        assert_eq!(ack_info(&build_ack(7, false)), Some((7, false)));
        assert_eq!(ack_info(&build_ack(9, true)), Some((9, true)));
    }

    #[test]
    fn backoff_slots_stay_inside_contention_window() {
        for be in 0..=10_u8 {
            let limit = 1_u32.unbounded_shl(u32::from(be.min(8)));
            for random in [0_u32, 1, 0x7F, 0xFFFF, 0xFFFF_FFFF, 0x1234_5678] {
                assert!(u32::from(csma_backoff_slots(random, be)) < limit);
            }
        }
    }

    #[test]
    fn backoff_rng_differs_per_device_and_jitter() {
        let mut device = BackoffRng::new(&[1, 0, 0, 0, 0, 0, 0, 0], 0);
        let mut other_device = BackoffRng::new(&[2, 0, 0, 0, 0, 0, 0, 0], 0);
        let mut other_jitter = BackoffRng::new(&[1, 0, 0, 0, 0, 0, 0, 0], 17);
        let words: [u32; 4] = from_fn(|_| device.next_u32());
        let other_device_words: [u32; 4] = from_fn(|_| other_device.next_u32());
        let other_jitter_words: [u32; 4] = from_fn(|_| other_jitter.next_u32());
        assert_ne!(words, other_device_words);
        assert_ne!(words, other_jitter_words);
        assert!(words.iter().all(|word| *word != 0));
        // All-zero EUI and jitter still yields a live generator.
        let mut zero = BackoffRng::new(&[0; 8], 0);
        assert_ne!(zero.next_u32(), 0);
    }

    #[test]
    fn parent_poll_response_requires_parent_source_and_exact_destination() {
        let ext = [1, 2, 3, 4, 5, 6, 7, 8];
        let pan = PanId::new(0x1234);
        let short = ShortAddress::new(0x5678);
        let parent = ShortAddress::new(0x0000);
        // Data, AR, PAN compression, short dst 0x5678, short src 0x0000.
        let from_parent = [0x61, 0x88, 0x42, 0x34, 0x12, 0x78, 0x56, 0x00, 0x00, 0xAA];
        assert!(is_parent_poll_response(&from_parent, pan, short, &ext, parent, &[0; 8]));

        // A neighbour router answering into our poll window is not the parent.
        let mut neighbour = from_parent;
        neighbour[7] = 0x01;
        assert!(!is_parent_poll_response(&neighbour, pan, short, &ext, parent, &[0; 8]));

        // The parent's broadcast is not a poll response.
        let mut broadcast = from_parent;
        broadcast[5] = 0xFF;
        broadcast[6] = 0xFF;
        assert!(!is_parent_poll_response(&broadcast, pan, short, &ext, parent, &[0; 8]));

        // A MAC command (e.g. a stray association response) is not data.
        let mut command = from_parent;
        command[0] = 0x63;
        assert!(!is_parent_poll_response(&command, pan, short, &ext, parent, &[0; 8]));

        // Truncated addressing never matches.
        assert!(!is_parent_poll_response(&from_parent[..6], pan, short, &ext, parent, &[0; 8]));

        // Extended destination (rejoin response queued by IEEE) from the
        // parent's short address is accepted.
        let by_ieee = [0x61, 0x8C, 0x07, 0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x00, 0x09];
        assert!(is_parent_poll_response(&by_ieee, pan, short, &ext, parent, &[0; 8]));
    }

    #[test]
    fn parent_command_parser_accepts_zigbee_command_framings() {
        assert_eq!(
            parse_parent_command(&build_beacon_request(1), 10),
            Some(MacCommandEvent::BeaconRequest(MlmeBeaconRequestIndication {
                destination_address: MacAddress::Short(PanId::BROADCAST, ShortAddress::BROADCAST),
                lqi:                 10,
                security_use:        false,
            }))
        );

        let request = build_association_request(
            2,
            &MacAddress::Short(PARENT_PAN, ShortAddress::new(0x0001)),
            &CHILD_EUI,
            &CapabilityInfo::new().with_allocate_address(true),
        );
        let association = parse_parent_command(&request, 20);
        assert!(matches!(association, Some(MacCommandEvent::AssociationRequest(_))), "association request rejected");
        let Some(MacCommandEvent::AssociationRequest(indication)) = association else {
            return;
        };
        assert_eq!(indication.device_address, CHILD_EUI);
        assert!(indication.capability_info.allocate_address());

        let router = MacAddress::Short(PARENT_PAN, ShortAddress::new(0x0001));
        let short_poll = build_data_request_short(3, &router, ShortAddress::new(0x4321));
        let poll_from = |source_address, lqi| {
            Some(MacCommandEvent::DataRequest(MlmeDataRequestIndication {
                source_address,
                destination_address: router,
                lqi,
                security_use: false,
                acked_without_frame_pending: false,
                ack_frame_pending: None,
            }))
        };
        assert_eq!(
            parse_parent_command(&short_poll, 30),
            poll_from(MacAddress::Short(PARENT_PAN, ShortAddress::new(0x4321)), 30)
        );
        let extended_poll = build_data_request(4, &router, &CHILD_EUI);
        assert_eq!(
            parse_parent_command(&extended_poll, 40),
            poll_from(MacAddress::Extended(PARENT_PAN, CHILD_EUI), 40)
        );

        assert_eq!(
            parse_parent_command(&build_orphan_notification(5, &CHILD_EUI), 50),
            Some(MacCommandEvent::OrphanNotification(MlmeOrphanIndication {
                orphan_address:      CHILD_EUI,
                destination_address: MacAddress::Short(PanId::BROADCAST, ShortAddress::BROADCAST),
                lqi:                 50,
                security_use:        false,
            }))
        );
    }

    #[test]
    fn parent_command_parser_rejects_malformed_or_secured_commands() {
        let router = MacAddress::Short(PARENT_PAN, ShortAddress::new(0x0001));
        let poll: [u8; 10] =
            assert_ok!(build_data_request_short(3, &router, ShortAddress::new(0x4321)).as_slice().try_into());

        // Secured command.
        let mut secured = poll;
        secured[0] |= 0x08;
        assert_eq!(parse_parent_command(&secured, 0), None);
        // Data Request without an ACK request.
        let mut no_ack = poll;
        no_ack[0] &= !0x20;
        assert_eq!(parse_parent_command(&no_ack, 0), None);
        // Trailing byte after the command identifier.
        let mut long = [0_u8; 11];
        long[..10].copy_from_slice(&poll);
        assert_eq!(parse_parent_command(&long, 0), None);
        // Truncated header.
        assert_eq!(parse_parent_command(&poll[..5], 0), None);
        // Broadcast source.
        let broadcast = build_data_request_short(3, &router, ShortAddress::new(0xFFFF));
        assert_eq!(parse_parent_command(&broadcast, 0), None);
        // Data frames are not commands.
        let data = assert_ok!(build_data_frame(&DataFrame {
            ack_request:   true,
            dst_address:   &router,
            frame_pending: false,
            own_extended:  &[0; 8],
            own_short:     ShortAddress::new(0x4321),
            payload:       &[0x04],
            sequence:      6,
            src_addr_mode: AddressMode::Short,
        }));
        assert_eq!(parse_parent_command(&data, 0), None);
        // A Beacon Request that asks for an ACK is malformed.
        let mut beacon_request = build_beacon_request(1);
        beacon_request[0] |= 0x20;
        assert_eq!(parse_parent_command(&beacon_request, 0), None);
    }
}
