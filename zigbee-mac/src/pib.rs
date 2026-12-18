//! MAC PAN Information Base (PIB) attributes and values.
//!
//! PIB attributes are the configuration interface between the Zigbee NWK layer
//! and the MAC. The NWK layer uses MLME-GET/SET to read and write these.
//!
//! [`State`] is re-exported at the crate root as `MacPib` and [`Error`] as
//! `PibError`.

use heapless::Vec;
use zigbee_types::{ChannelMask, IeeeAddress, PanId, ShortAddress};

/// Base superframe duration in symbols (960).
pub const A_BASE_SUPERFRAME_DURATION: u32 = 960;
/// aBaseSuperframeDuration at 2.4 GHz (960 symbols × 16 µs): the unit of
/// `macTransactionPersistenceTime` in a non-beacon PAN.
pub const BASE_SUPERFRAME_DURATION_US: u32 = A_BASE_SUPERFRAME_DURATION.strict_mul(16);
/// Capacity of the beacon payload (`macBeaconPayload`, 52 bytes for Zigbee).
const BEACON_PAYLOAD_CAPACITY: usize = 52;
/// IEEE 802.15.4 default `macTransactionPersistenceTime` (0x01F4 unit
/// periods): how long a parent holds an indirect frame for a sleepy child.
pub const DEFAULT_TRANSACTION_PERSISTENCE_TIME: u16 = 0x01F4;
/// The largest IEEE 802.15.4 `ScanDuration`: an MLME-SCAN asking for more is
/// refused.
pub const MAX_SCAN_DURATION: u8 = 14;
/// Symbol rate at 2.4 GHz in symbols/second.
pub const SYMBOL_RATE_2_4GHZ: u32 = 62_500;

/// The beacon fields of the PIB.
#[derive(Debug, Clone)]
struct Beacon {
    /// `macAssociationPermit`: association requests are accepted.
    association_permit: bool = false,
    /// `macBeaconOrder` (15: non-beacon mode).
    order:              u8 = 15,
    /// `macBeaconPayload`.
    payload:            Payload = Payload::new(),
    /// `macSuperframeOrder` (15: non-beacon mode).
    superframe_order:   u8 = 15,
}

/// The parent coordinator fields of the PIB.
#[derive(Debug, Clone)]
struct Coordinator {
    /// `macAssociatedPANCoord`: associated with the PAN coordinator.
    associated_pan_coord: bool = false,
    /// `macCoordExtendedAddress`.
    extended_address:     IeeeAddress = [0; 8],
    /// `macCoordShortAddress` (0xFFFF: none).
    short_address:        ShortAddress = ShortAddress::new(0xFFFF),
}

/// Invalid PIB update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The value has the wrong type or lies outside the attribute's range.
    InvalidValue,
    /// The attribute cannot be written.
    ReadOnly,
}

/// MAC PIB attribute identifiers (IEEE 802.15.4 Table 8-82).
///
/// Only attributes actually used by Zigbee PRO R22 are included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum Attribute {
    /// True if this device is associated with the PAN coordinator.
    MacAssociatedPanCoord = 0x56,
    /// True = accepting association requests (join permit open).
    MacAssociationPermit = 0x41,
    /// Auto data-request after beacon with pending bit (ZED).
    MacAutoRequest       = 0x42,
    /// Beacon order. ALWAYS 15 for Zigbee PRO (non-beacon mode).
    MacBeaconOrder       = 0x47,
    /// Beacon payload bytes (NWK beacon content for ZC/ZR).
    MacBeaconPayload     = 0x45,
    /// Length of beacon payload.
    MacBeaconPayloadLength = 0x46,
    /// Beacon sequence number.
    MacBsn               = 0x49,
    /// Extended address of our parent coordinator/router.
    MacCoordExtendedAddress = 0x4A,
    /// Short address of our parent coordinator/router.
    MacCoordShortAddress = 0x4B,
    /// Data/command frame sequence number.
    MacDsn               = 0x4C,
    /// Own 64-bit IEEE address (read from hardware, usually read-only).
    MacExtendedAddress   = 0x6F,
    /// Max backoff exponent (default 5).
    MacMaxBe             = 0x57,
    /// Max CSMA-CA backoffs (default 4).
    MacMaxCsmaBackoffs   = 0x4E,
    /// Max frame retries after ACK failure (default 3).
    MacMaxFrameRetries   = 0x59,
    /// Max wait for indirect TX frame (symbols).
    MacMaxFrameTotalWaitTime = 0x58,
    /// Min backoff exponent (default 3 for 2.4 GHz).
    MacMinBe             = 0x4F,
    /// PAN ID of the network we're in. Default: 0xFFFF (not associated).
    MacPanId             = 0x50,
    /// Promiscuous mode (sniffer use).
    MacPromiscuousMode   = 0x51,
    /// Response wait time for association etc.
    MacResponseWaitTime  = 0x5A,
    /// RX enabled during idle (true for ZC/ZR, false for sleepy ZED).
    MacRxOnWhenIdle      = 0x52,
    /// Own 16-bit short address. Default: 0xFFFF (unassigned).
    MacShortAddress      = 0x53,
    /// Superframe order. ALWAYS 15 for Zigbee PRO.
    MacSuperframeOrder   = 0x54,
    /// How long coordinator stores indirect frames (symbols).
    MacTransactionPersistenceTime = 0x55,
    /// CCA mode.
    PhyCcaMode           = 0x03,
    /// Supported channels bitmask (0x07FFF800 for 2.4 GHz).
    PhyChannelsSupported = 0x01,
    /// Current channel (11-26 for 2.4 GHz).
    PhyCurrentChannel    = 0x00,
    /// Channel page (always 0 for 2.4 GHz Zigbee).
    PhyCurrentPage       = 0x04,
    /// TX power in dBm.
    PhyTransmitPower     = 0x02,
}

/// Fixed-capacity beacon payload buffer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Payload {
    /// The payload bytes.
    bytes: Vec<u8, BEACON_PAYLOAD_CAPACITY>,
}

impl Payload {
    /// The payload bytes.
    #[inline]
    #[must_use = "the payload is only read"]
    pub fn as_slice(&self) -> &[u8] { &self.bytes }

    /// A payload holding `data`, or `None` when `data` is longer than the
    /// 52 bytes a beacon payload holds.
    #[inline]
    #[must_use = "the payload is only built"]
    pub fn from_slice(data: &[u8]) -> Option<Self> { Vec::from_slice(data).ok().map(|bytes| Self { bytes }) }

    /// Number of payload bytes; at most 52, so it fits the
    /// `macBeaconPayloadLength` octet.
    const fn len_octet(&self) -> u8 { self.bytes.len().truncate() }

    /// An empty payload.
    #[inline]
    #[must_use = "the payload is only built"]
    pub const fn new() -> Self { Self { bytes: Vec::new() } }
}

/// Value container for PIB GET/SET operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// A boolean attribute.
    Bool(bool),
    /// An IEEE (extended) address.
    ExtendedAddress(IeeeAddress),
    /// A signed octet (TX power in dBm).
    I8(i8),
    /// A PAN ID.
    PanId(PanId),
    /// Variable-length beacon payload (max 52 bytes for Zigbee).
    Payload(Payload),
    /// A short (network) address.
    ShortAddress(ShortAddress),
    /// A 16-bit attribute.
    U16(u16),
    /// A 32-bit attribute.
    U32(u32),
    /// An octet attribute.
    U8(u8),
}

impl Value {
    /// The value of a [`Self::Bool`].
    #[inline]
    #[must_use = "the value is only read"]
    pub const fn as_bool(&self) -> Option<bool> { if let Self::Bool(value) = *self { Some(value) } else { None } }

    /// The address of a [`Self::ExtendedAddress`].
    #[inline]
    #[must_use = "the value is only read"]
    pub const fn as_extended_address(&self) -> Option<IeeeAddress> {
        if let Self::ExtendedAddress(address) = *self { Some(address) } else { None }
    }

    /// The value of a [`Self::I8`].
    #[inline]
    #[must_use = "the value is only read"]
    pub const fn as_i8(&self) -> Option<i8> { if let Self::I8(value) = *self { Some(value) } else { None } }

    /// The PAN ID of a [`Self::PanId`].
    #[inline]
    #[must_use = "the value is only read"]
    pub const fn as_pan_id(&self) -> Option<PanId> { if let Self::PanId(pan_id) = *self { Some(pan_id) } else { None } }

    /// The address of a [`Self::ShortAddress`].
    #[inline]
    #[must_use = "the value is only read"]
    pub const fn as_short_address(&self) -> Option<ShortAddress> {
        if let Self::ShortAddress(address) = *self { Some(address) } else { None }
    }

    /// The value of a [`Self::U16`].
    #[inline]
    #[must_use = "the value is only read"]
    pub const fn as_u16(&self) -> Option<u16> { if let Self::U16(value) = *self { Some(value) } else { None } }

    /// The value of a [`Self::U32`].
    #[inline]
    #[must_use = "the value is only read"]
    pub const fn as_u32(&self) -> Option<u32> { if let Self::U32(value) = *self { Some(value) } else { None } }

    /// The value of a [`Self::U8`].
    #[inline]
    #[must_use = "the value is only read"]
    pub const fn as_u8(&self) -> Option<u8> { if let Self::U8(value) = *self { Some(value) } else { None } }
}

/// Portable IEEE 802.15.4 MAC and PHY PIB state.
///
/// Hardware side effects such as channel selection, TX power, and address
/// filter programming are deliberately left to the software-MAC wrapper.
#[derive(Debug, Clone)]
pub struct State {
    /// `macAutoRequest`.
    auto_request:                 bool = true,
    /// The beacon attributes.
    beacon:                       Beacon = Beacon { .. },
    /// `macBSN`.
    bsn:                          u8,
    /// The parent coordinator attributes.
    coordinator:                  Coordinator = Coordinator { .. },
    /// `phyCurrentChannel`.
    current_channel:              u8 = 11,
    /// `macDSN`.
    dsn:                          u8,
    /// `macExtendedAddress`.
    extended_address:             IeeeAddress,
    /// `macMaxBE`.
    max_be:                       u8 = 5,
    /// `macMaxCSMABackoffs`.
    max_csma_backoffs:            u8 = 4,
    /// `macMaxFrameRetries`.
    max_frame_retries:            u8 = 3,
    /// `macMaxFrameTotalWaitTime`.
    max_frame_total_wait_time:    u32 = 0,
    /// `macMinBE`.
    min_be:                       u8 = 3,
    /// `macPANId` (0xFFFF: not associated).
    pan_id:                       PanId = PanId::new(0xFFFF),
    /// `macPromiscuousMode`.
    promiscuous:                  bool = false,
    /// `macResponseWaitTime`.
    response_wait_time:           u8 = 32,
    /// `macRxOnWhenIdle`.
    rx_on_when_idle:              bool = false,
    /// `macShortAddress` (0xFFFF: unassigned).
    short_address:                ShortAddress = ShortAddress::new(0xFFFF),
    /// `macTransactionPersistenceTime`.
    transaction_persistence_time: u16 = DEFAULT_TRANSACTION_PERSISTENCE_TIME,
    /// `phyTransmitPower` in dBm.
    transmit_power:               i8 = 0,
}

impl State {
    /// `macBSN`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn bsn(&self) -> u8 { self.bsn }

    /// `macCoordExtendedAddress`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn coord_extended_address(&self) -> IeeeAddress { self.coordinator.extended_address }

    /// `macCoordShortAddress`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn coord_short_address(&self) -> ShortAddress { self.coordinator.short_address }

    /// `phyCurrentChannel`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn current_channel(&self) -> u8 { self.current_channel }

    /// `macDSN`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn dsn(&self) -> u8 { self.dsn }

    /// `macExtendedAddress`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn extended_address(&self) -> IeeeAddress { self.extended_address }

    /// MLME-GET: the value of `attr`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn get(&self, attr: Attribute) -> Value {
        match attr {
            Attribute::MacAssociatedPanCoord => Value::Bool(self.coordinator.associated_pan_coord),
            Attribute::MacAssociationPermit => Value::Bool(self.beacon.association_permit),
            Attribute::MacAutoRequest => Value::Bool(self.auto_request),
            Attribute::MacBeaconOrder => Value::U8(self.beacon.order),
            Attribute::MacBeaconPayload => Value::Payload(self.beacon.payload.clone()),
            Attribute::MacBeaconPayloadLength => Value::U8(self.beacon.payload.len_octet()),
            Attribute::MacBsn => Value::U8(self.bsn),
            Attribute::MacCoordExtendedAddress => Value::ExtendedAddress(self.coordinator.extended_address),
            Attribute::MacCoordShortAddress => Value::ShortAddress(self.coordinator.short_address),
            Attribute::MacDsn => Value::U8(self.dsn),
            Attribute::MacExtendedAddress => Value::ExtendedAddress(self.extended_address),
            Attribute::MacMaxBe => Value::U8(self.max_be),
            Attribute::MacMaxCsmaBackoffs => Value::U8(self.max_csma_backoffs),
            Attribute::MacMaxFrameRetries => Value::U8(self.max_frame_retries),
            Attribute::MacMaxFrameTotalWaitTime => Value::U32(self.max_frame_total_wait_time),
            Attribute::MacMinBe => Value::U8(self.min_be),
            Attribute::MacPanId => Value::PanId(self.pan_id),
            Attribute::MacPromiscuousMode => Value::Bool(self.promiscuous),
            Attribute::MacResponseWaitTime => Value::U8(self.response_wait_time),
            Attribute::MacRxOnWhenIdle => Value::Bool(self.rx_on_when_idle),
            Attribute::MacShortAddress => Value::ShortAddress(self.short_address),
            Attribute::MacSuperframeOrder => Value::U8(self.beacon.superframe_order),
            Attribute::MacTransactionPersistenceTime => Value::U16(self.transaction_persistence_time),
            Attribute::PhyCcaMode => Value::U8(1),
            Attribute::PhyChannelsSupported => Value::U32(ChannelMask::ALL_2_4GHZ.bits()),
            Attribute::PhyCurrentChannel => Value::U8(self.current_channel),
            Attribute::PhyCurrentPage => Value::U8(0),
            Attribute::PhyTransmitPower => Value::I8(self.transmit_power),
        }
    }

    /// `macMaxBE`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn max_be(&self) -> u8 { self.max_be }

    /// `macMaxCSMABackoffs`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn max_csma_backoffs(&self) -> u8 { self.max_csma_backoffs }

    /// `macMaxFrameRetries`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn max_frame_retries(&self) -> u8 { self.max_frame_retries }

    /// `macMinBE`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn min_be(&self) -> u8 { self.min_be }

    /// The IEEE 802.15.4 defaults for a node with `extended_address`, its
    /// sequence numbers seeded with `dsn` and `bsn`.
    #[inline]
    #[must_use = "the PIB is only built"]
    pub const fn new(extended_address: IeeeAddress, dsn: u8, bsn: u8) -> Self {
        Self { bsn, dsn, extended_address, .. }
    }

    /// The next beacon sequence number (`macBSN`, then incremented).
    #[inline]
    pub const fn next_bsn(&mut self) -> u8 {
        let sequence = self.bsn;
        self.bsn = self.bsn.wrapping_add(1);
        sequence
    }

    /// The next data/command sequence number (`macDSN`, then incremented).
    #[inline]
    pub const fn next_dsn(&mut self) -> u8 {
        let sequence = self.dsn;
        self.dsn = self.dsn.wrapping_add(1);
        sequence
    }

    /// `macPANId`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn pan_id(&self) -> PanId { self.pan_id }

    /// `macPromiscuousMode`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn promiscuous(&self) -> bool { self.promiscuous }

    /// MLME-RESET with default PIB: every attribute but the extended address
    /// returns to its default, the sequence numbers are seeded with `dsn`
    /// and `bsn`.
    #[inline]
    pub fn reset(&mut self, dsn: u8, bsn: u8) { *self = Self::new(self.extended_address, dsn, bsn); }

    /// `macRxOnWhenIdle`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn rx_on_when_idle(&self) -> bool { self.rx_on_when_idle }

    /// MLME-SET: write `update` to `attr`.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`] for `phyChannelsSupported`, and
    /// [`Error::InvalidValue`] for a value of the wrong type or outside the
    /// attribute's range.
    #[inline]
    pub fn set(&mut self, attr: Attribute, update: Value) -> Result<(), Error> {
        match (attr, update) {
            (Attribute::MacShortAddress, Value::ShortAddress(value)) => self.short_address = value,
            (Attribute::MacPanId, Value::PanId(value)) => self.pan_id = value,
            (Attribute::MacExtendedAddress, Value::ExtendedAddress(value)) => self.extended_address = value,
            (Attribute::MacCoordShortAddress, Value::ShortAddress(value)) => {
                self.coordinator.short_address = value;
            },
            (Attribute::MacCoordExtendedAddress, Value::ExtendedAddress(value)) => {
                self.coordinator.extended_address = value;
            },
            (Attribute::MacAssociatedPanCoord, Value::Bool(value)) => {
                self.coordinator.associated_pan_coord = value;
            },
            (Attribute::MacRxOnWhenIdle, Value::Bool(value)) => self.rx_on_when_idle = value,
            (Attribute::MacAssociationPermit, Value::Bool(value)) => self.beacon.association_permit = value,
            (Attribute::MacBeaconOrder, Value::U8(value)) if value <= 15 => self.beacon.order = value,
            (Attribute::MacSuperframeOrder, Value::U8(value)) if value <= 15 => {
                self.beacon.superframe_order = value;
            },
            (Attribute::MacBeaconPayload, Value::Payload(value)) => self.beacon.payload = value,
            (Attribute::MacBeaconPayloadLength, Value::U8(value)) if value == self.beacon.payload.len_octet() => {},
            (Attribute::MacAutoRequest, Value::Bool(value)) => self.auto_request = value,
            (Attribute::MacMaxCsmaBackoffs, Value::U8(value)) if value <= 5 => self.max_csma_backoffs = value,
            (Attribute::MacMinBe, Value::U8(value)) if value <= self.max_be && value <= 8 => self.min_be = value,
            (Attribute::MacMaxBe, Value::U8(value)) if value >= self.min_be && value <= 8 => self.max_be = value,
            (Attribute::MacMaxFrameRetries, Value::U8(value)) if value <= 7 => self.max_frame_retries = value,
            (Attribute::MacMaxFrameTotalWaitTime, Value::U32(value)) => {
                self.max_frame_total_wait_time = value;
            },
            (Attribute::MacResponseWaitTime, Value::U8(value)) => self.response_wait_time = value,
            (Attribute::MacDsn, Value::U8(value)) => self.dsn = value,
            (Attribute::MacBsn, Value::U8(value)) => self.bsn = value,
            (Attribute::MacTransactionPersistenceTime, Value::U16(value)) => {
                self.transaction_persistence_time = value;
            },
            (Attribute::MacPromiscuousMode, Value::Bool(value)) => self.promiscuous = value,
            (Attribute::PhyCurrentChannel, Value::U8(value)) if (11..=26).contains(&value) => {
                self.current_channel = value;
            },
            (Attribute::PhyTransmitPower, Value::I8(value)) => self.transmit_power = value,
            (Attribute::PhyCcaMode, Value::U8(1)) | (Attribute::PhyCurrentPage, Value::U8(0)) => {},
            (Attribute::PhyChannelsSupported, _) => return Err(Error::ReadOnly),
            _ => return Err(Error::InvalidValue),
        }
        Ok(())
    }

    /// Record the PAN and the short address the MAC now uses.
    pub(crate) const fn set_addresses(&mut self, pan_id: PanId, short_address: ShortAddress) {
        self.pan_id = pan_id;
        self.short_address = short_address;
    }

    /// Record whether the node is associated with the PAN coordinator.
    pub(crate) const fn set_associated_pan_coord(&mut self, associated: bool) {
        self.coordinator.associated_pan_coord = associated;
    }

    /// Record a new parent coordinator: not (yet) associated with the PAN
    /// coordinator.
    pub(crate) const fn set_coordinator(&mut self, short_address: ShortAddress, extended_address: IeeeAddress) {
        self.coordinator = Coordinator { extended_address, short_address, .. };
    }

    /// Record the channel the radio is tuned to.
    pub(crate) const fn set_current_channel(&mut self, channel: u8) { self.current_channel = channel; }

    /// Record `macRxOnWhenIdle`.
    pub(crate) const fn set_rx_on_when_idle(&mut self, rx_on_when_idle: bool) {
        self.rx_on_when_idle = rx_on_when_idle;
    }

    /// `macShortAddress`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn short_address(&self) -> ShortAddress { self.short_address }

    /// `macTransactionPersistenceTime`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn transaction_persistence_time(&self) -> u16 { self.transaction_persistence_time }

    /// `phyTransmitPower` in dBm.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn transmit_power(&self) -> i8 { self.transmit_power }
}

/// Scan duration per channel in symbols:
/// aBaseSuperframeDuration × (2^`exponent` + 1).
///
/// # Panics
///
/// For an `exponent` of 32 or more; IEEE 802.15.4 allows 0 to 14.
#[inline]
#[must_use = "the duration is only computed"]
pub const fn scan_duration_symbols(exponent: u8) -> u32 {
    A_BASE_SUPERFRAME_DURATION.strict_mul(1_u32.strict_shl(exponent.widen()).strict_add(1))
}

/// Scan duration per channel in microseconds.
///
/// # Panics
///
/// For an `exponent` of 32 or more; IEEE 802.15.4 allows 0 to 14.
#[inline]
#[must_use = "the duration is only computed"]
pub const fn scan_duration_us(exponent: u8) -> u64 {
    let symbols: u64 = scan_duration_symbols(exponent).widen();
    symbols.strict_mul(1_000_000).div_euclid(SYMBOL_RATE_2_4GHZ.widen())
}

/// `macTransactionPersistenceTime` in milliseconds (rounded down).
#[inline]
#[must_use = "the time is only computed"]
pub const fn transaction_persistence_ms(units: u16) -> u32 {
    let periods: u32 = units.widen();
    periods.strict_mul(BASE_SUPERFRAME_DURATION_US).div_euclid(1_000)
}

/// The fewest `macTransactionPersistenceTime` unit periods that last at
/// least `ms` milliseconds (7 680 ms: 0x01F4).
#[inline]
#[must_use = "the time is only computed"]
pub const fn transaction_persistence_units(ms: u16) -> u16 {
    let micros: u32 = ms.widen();
    // At most 65 535 000 µs / 15 360 µs, rounded up: 4 267 periods, which a
    // u16 holds.
    micros.strict_mul(1_000).div_ceil(BASE_SUPERFRAME_DURATION_US).truncate()
}

#[cfg(test)]
mod tests {
    use super::*;

    const IEEE: IeeeAddress = [0x02, 1, 2, 3, 4, 5, 6, 7];

    #[test]
    fn mac_pib_uses_zigbee_defaults() {
        let pib = State::new(IEEE, 0x12, 0x34);

        assert_eq!(pib.get(Attribute::MacShortAddress), Value::ShortAddress(ShortAddress::new(0xFFFF)));
        assert_eq!(pib.get(Attribute::MacPanId), Value::PanId(PanId::new(0xFFFF)));
        assert_eq!(pib.get(Attribute::MacExtendedAddress), Value::ExtendedAddress(IEEE));
        assert_eq!(pib.get(Attribute::MacBeaconOrder), Value::U8(15));
        assert_eq!(pib.get(Attribute::MacSuperframeOrder), Value::U8(15));
        assert_eq!(pib.get(Attribute::MacMaxCsmaBackoffs), Value::U8(4));
        assert_eq!(pib.get(Attribute::MacMinBe), Value::U8(3));
        assert_eq!(pib.get(Attribute::MacMaxBe), Value::U8(5));
        assert_eq!(pib.get(Attribute::MacMaxFrameRetries), Value::U8(3));
        assert_eq!(pib.get(Attribute::MacResponseWaitTime), Value::U8(32));
        assert_eq!(pib.get(Attribute::MacTransactionPersistenceTime), Value::U16(0x01F4));
        assert_eq!(pib.get(Attribute::PhyCurrentChannel), Value::U8(11));
        assert_eq!(pib.get(Attribute::MacDsn), Value::U8(0x12));
        assert_eq!(pib.get(Attribute::MacBsn), Value::U8(0x34));
    }

    #[test]
    fn mac_pib_round_trips_writable_values() {
        let mut pib = State::new(IEEE, 0, 0);
        let updates = [
            (Attribute::MacShortAddress, Value::ShortAddress(ShortAddress::new(0x1234))),
            (Attribute::MacPanId, Value::PanId(PanId::new(0x5678))),
            (Attribute::MacRxOnWhenIdle, Value::Bool(true)),
            (Attribute::MacMaxCsmaBackoffs, Value::U8(5)),
            (Attribute::MacMinBe, Value::U8(2)),
            (Attribute::MacMaxBe, Value::U8(7)),
            (Attribute::MacMaxFrameRetries, Value::U8(6)),
            (Attribute::PhyCurrentChannel, Value::U8(26)),
            (Attribute::PhyTransmitPower, Value::I8(-8)),
        ];

        for (attribute, value) in updates {
            assert_eq!(pib.set(attribute, value.clone()), Ok(()));
            assert_eq!(pib.get(attribute), value);
        }
    }

    #[test]
    fn mac_pib_rejects_invalid_or_read_only_values() {
        let mut pib = State::new(IEEE, 0, 0);
        assert_eq!(pib.set(Attribute::PhyCurrentChannel, Value::U8(10)), Err(Error::InvalidValue));
        assert_eq!(pib.set(Attribute::MacMinBe, Value::U8(6)), Err(Error::InvalidValue));
        assert_eq!(
            pib.set(Attribute::PhyChannelsSupported, Value::U32(ChannelMask::ALL_2_4GHZ.bits())),
            Err(Error::ReadOnly)
        );
    }

    #[test]
    fn mac_pib_reset_preserves_ieee_and_reseeds_sequences() {
        let mut pib = State::new(IEEE, u8::MAX, u8::MAX);
        assert_eq!(pib.set(Attribute::MacShortAddress, Value::ShortAddress(ShortAddress::new(0x1234))), Ok(()));
        assert_eq!(pib.next_dsn(), u8::MAX);
        assert_eq!(pib.next_dsn(), 0);

        pib.reset(7, 9);

        assert_eq!(pib.get(Attribute::MacExtendedAddress), Value::ExtendedAddress(IEEE));
        assert_eq!(pib.get(Attribute::MacShortAddress), Value::ShortAddress(ShortAddress::new(0xFFFF)));
        assert_eq!(pib.next_dsn(), 7);
        assert_eq!(pib.next_bsn(), 9);
    }

    /// The beacon payload length attribute follows the payload, and the
    /// scan and persistence durations keep their IEEE 802.15.4 values.
    #[test]
    fn mac_pib_payload_length_and_durations() {
        let mut pib = State::new(IEEE, 0, 0);
        let payload = assert_some!(Payload::from_slice(&[0x00, 0x22, 0x84]));
        assert_eq!(pib.set(Attribute::MacBeaconPayload, Value::Payload(payload)), Ok(()));
        assert_eq!(pib.get(Attribute::MacBeaconPayloadLength), Value::U8(3));
        assert_eq!(pib.set(Attribute::MacBeaconPayloadLength, Value::U8(3)), Ok(()));
        assert_eq!(pib.set(Attribute::MacBeaconPayloadLength, Value::U8(4)), Err(Error::InvalidValue));
        assert!(Payload::from_slice(&[0; 53]).is_none());
        assert_eq!(scan_duration_symbols(3), 8_640);
        assert_eq!(scan_duration_us(3), 138_240);
        assert_eq!(transaction_persistence_ms(DEFAULT_TRANSACTION_PERSISTENCE_TIME), 7_680);
    }

    /// Milliseconds round up to whole unit periods, so a transaction lasts
    /// at least the time asked for.
    #[test]
    fn transaction_persistence_rounds_up_to_whole_periods() {
        assert_eq!(transaction_persistence_units(7_680), DEFAULT_TRANSACTION_PERSISTENCE_TIME);
        assert_eq!(transaction_persistence_units(1), 1);
        assert_eq!(transaction_persistence_units(3_000), 196);
        assert!(transaction_persistence_ms(196) >= 3_000);
        assert_eq!(transaction_persistence_units(30_000), 1_954);
        assert_eq!(transaction_persistence_units(u16::MAX), 4_267);
    }
}
