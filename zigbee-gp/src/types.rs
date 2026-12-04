//! Green Power identifiers, enumerations and alias derivation.

pub mod alias_seq;
pub mod cmd;
pub mod device_id;

use crate::{Error, Result};

/// `SrcID` value meaning "unspecified" (used e.g. by Channel Request).
pub const SRC_ID_UNSPECIFIED: u32 = 0x0000_0000;
/// `SrcID` value meaning "all".
pub const SRC_ID_ALL: u32 = 0xFFFF_FFFF;
/// The first of the reserved `SrcID`s 0xFFFFFFF9 to 0xFFFFFFFF.
const SRC_ID_FIRST_RESERVED: u32 = 0xFFFF_FFF9;
/// The largest alias NWK address that is not reserved (0xFFF8 to 0xFFFF
/// are).
const ALIAS_LAST_VALID: u16 = 0xFFF7;
/// The alias of a GPD whose low `SrcID` half and its XOR with the high half
/// are both 0.
const ALIAS_OF_ZERO: u16 = 0x0007;
/// How far a reserved alias is moved down.
const ALIAS_RESERVED_STEP: u16 = 8;

/// An IEEE (EUI-64) address, little-endian as on air.
pub type IeeeAddress = zigbee_types::IeeeAddress;

/// GPD `ApplicationID` (Extended NWK Frame Control bits 0-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u8)]
pub enum ApplicationId {
    /// GPD identified by a 32-bit `SrcID`.
    SrcId = 0b000,
    /// Low-power end device (LPED); not processed by this crate.
    Lped  = 0b001,
    /// GPD identified by its IEEE address and an endpoint.
    Ieee  = 0b010,
}

impl ApplicationId {
    /// Decode a 3-bit `ApplicationID`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for the reserved values 0b011 to 0b111.
    #[inline]
    pub const fn from_bits(bits: u8) -> Result<Self> {
        match bits & 0x07 {
            0b000 => Ok(Self::SrcId),
            0b001 => Ok(Self::Lped),
            0b010 => Ok(Self::Ieee),
            _ => Err(Error::Unsupported),
        }
    }
}

const impl From<ApplicationId> for u8 {
    /// The 3-bit `ApplicationID` sub-field.
    #[inline]
    fn from(app: ApplicationId) -> Self {
        match app {
            ApplicationId::SrcId => 0b000,
            ApplicationId::Lped => 0b001,
            ApplicationId::Ieee => 0b010,
        }
    }
}

/// Identity of a Green Power Device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GpdId {
    /// `ApplicationID` 0b010.
    Ieee {
        /// GPD IEEE address (little-endian as on air).
        ieee:     IeeeAddress,
        /// GPD endpoint.
        endpoint: u8,
    },
    /// `ApplicationID` 0b000.
    SrcId(u32),
}

impl GpdId {
    /// `ApplicationID` of this identifier.
    #[inline]
    #[must_use = "the application identifier is only read"]
    pub const fn application_id(&self) -> ApplicationId {
        match *self {
            Self::Ieee { endpoint: _, ieee: _ } => ApplicationId::Ieee,
            Self::SrcId(_) => ApplicationId::SrcId,
        }
    }

    /// True for `SrcID`s that are reserved and must not be commissioned
    /// (0, 0xFFFFFFF9-0xFFFFFFFF).
    #[inline]
    #[must_use = "the identifier is only classified"]
    pub const fn is_reserved(&self) -> bool {
        match *self {
            Self::Ieee { endpoint: _, ieee } => ieee == [0; 8] || ieee == [0xFF; 8],
            Self::SrcId(id) => id == SRC_ID_UNSPECIFIED || id >= SRC_ID_FIRST_RESERVED,
        }
    }

    /// Lower 32 bits of the identifier (`SrcID` or the 4 LSB of the IEEE
    /// address), used for alias derivation and TC-LK key wrapping.
    #[inline]
    #[must_use = "the identifier bits are only read"]
    pub const fn low32(&self) -> u32 {
        match *self {
            Self::Ieee { endpoint: _, ieee: [byte0, byte1, byte2, byte3, ..] } => {
                u32::from_le_bytes([byte0, byte1, byte2, byte3])
            },
            Self::SrcId(id) => id,
        }
    }

    /// Identity match per GP spec: IEEE endpoints 0x00 and 0xFF are
    /// wildcards.
    #[inline]
    #[must_use = "the identities are only compared"]
    pub const fn matches(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Self::SrcId(own), Self::SrcId(theirs)) => own == theirs,
            (
                Self::Ieee { endpoint: own_endpoint, ieee: own_ieee },
                Self::Ieee { endpoint: other_endpoint, ieee: other_ieee },
            ) => {
                own_ieee == other_ieee
                    && (own_endpoint == other_endpoint
                        || matches!(own_endpoint, 0x00 | 0xFF)
                        || matches!(other_endpoint, 0x00 | 0xFF))
            },
            (Self::Ieee { endpoint: _, ieee: _ }, Self::SrcId(_))
            | (Self::SrcId(_), Self::Ieee { endpoint: _, ieee: _ }) => false,
        }
    }

    /// Encoded length of the GPD ID field in GP cluster commands
    /// (4 for `SrcID`, 9 for IEEE + endpoint).
    #[inline]
    #[must_use = "the length is only computed"]
    pub const fn wire_len(&self) -> usize {
        match *self {
            Self::Ieee { endpoint: _, ieee: _ } => 9,
            Self::SrcId(_) => 4,
        }
    }
}

/// GP security level (Extended NWK Frame Control bits 3-4).
#[derive(Debug, Clone, Copy, Eq, PartialOrd, Ord)]
#[derive_const(PartialEq)]
#[non_exhaustive]
#[repr(u8)]
pub enum SecurityLevel {
    /// No security.
    None           = 0b00,
    /// Deprecated short-MIC level; reserved since GP 1.1 and rejected.
    Reserved       = 0b01,
    /// Full 4-byte frame counter and 4-byte MIC.
    FullCounterMic = 0b10,
    /// Encryption plus full frame counter and MIC.
    Encrypted      = 0b11,
}

impl SecurityLevel {
    /// Decode the 2-bit field.
    #[inline]
    #[must_use = "the security level is only decoded"]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::None,
            1 => Self::Reserved,
            2 => Self::FullCounterMic,
            _ => Self::Encrypted,
        }
    }

    /// Whether frames at this level carry a 4-byte counter and MIC.
    #[inline]
    #[must_use = "the security level is only classified"]
    pub const fn is_protected(self) -> bool { matches!(self, Self::FullCounterMic | Self::Encrypted) }
}

const impl From<SecurityLevel> for u8 {
    /// The 2-bit security level sub-field.
    #[inline]
    fn from(level: SecurityLevel) -> Self {
        match level {
            SecurityLevel::None => 0b00,
            SecurityLevel::Reserved => 0b01,
            SecurityLevel::FullCounterMic => 0b10,
            SecurityLevel::Encrypted => 0b11,
        }
    }
}

/// GP security key type (3 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u8)]
pub enum KeyType {
    /// No key.
    NoKey                = 0b000,
    /// Zigbee network key.
    NwkKey               = 0b001,
    /// GPD group key.
    GpdGroupKey          = 0b010,
    /// NWK-key derived GPD group key.
    NwkKeyDerivedGroupKey = 0b011,
    /// Out-of-the-box individual GPD key.
    IndividualKey        = 0b100,
    /// Individual key derived from the GPD group key.
    DerivedIndividualKey = 0b111,
}

impl KeyType {
    /// Decode the 3-bit field; reserved values (0b101, 0b110) are rejected.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for the reserved values 0b101 and 0b110.
    #[inline]
    pub const fn from_bits(bits: u8) -> Result<Self> {
        match bits & 0x07 {
            0b000 => Ok(Self::NoKey),
            0b001 => Ok(Self::NwkKey),
            0b010 => Ok(Self::GpdGroupKey),
            0b011 => Ok(Self::NwkKeyDerivedGroupKey),
            0b100 => Ok(Self::IndividualKey),
            0b111 => Ok(Self::DerivedIndividualKey),
            _ => Err(Error::Unsupported),
        }
    }

    /// Value of the 1-bit `SecurityKey` sub-field of the Extended NWK FC
    /// that corresponds to this key type (1 = individual key).
    #[inline]
    #[must_use = "the key type is only classified"]
    pub const fn is_individual(self) -> bool { matches!(self, Self::IndividualKey | Self::DerivedIndividualKey) }
}

const impl From<KeyType> for u8 {
    /// The 3-bit key type sub-field.
    #[inline]
    fn from(key_type: KeyType) -> Self {
        match key_type {
            KeyType::NoKey => 0b000,
            KeyType::NwkKey => 0b001,
            KeyType::GpdGroupKey => 0b010,
            KeyType::NwkKeyDerivedGroupKey => 0b011,
            KeyType::IndividualKey => 0b100,
            KeyType::DerivedIndividualKey => 0b111,
        }
    }
}

/// GP communication mode (Pairing options / sink tables).
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[non_exhaustive]
#[repr(u8)]
pub enum CommunicationMode {
    /// Full unicast with GP Notification Response.
    FullUnicast        = 0b00,
    /// Groupcast to the GPD-ID derived group.
    DerivedGroupcast   = 0b01,
    /// Groupcast to a pre-commissioned group.
    CommissionedGroupcast = 0b10,
    /// Lightweight unicast (no response, no tunnelling delay).
    LightweightUnicast = 0b11,
}

impl CommunicationMode {
    /// Decode the 2-bit field.
    #[inline]
    #[must_use = "the communication mode is only decoded"]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::FullUnicast,
            1 => Self::DerivedGroupcast,
            2 => Self::CommissionedGroupcast,
            _ => Self::LightweightUnicast,
        }
    }

    /// Whether this is a unicast mode (carries sink IEEE + NWK).
    #[inline]
    #[must_use = "the communication mode is only classified"]
    pub const fn is_unicast(self) -> bool { matches!(self, Self::FullUnicast | Self::LightweightUnicast) }
}

impl From<CommunicationMode> for u8 {
    /// The 2-bit communication mode sub-field.
    #[inline]
    fn from(mode: CommunicationMode) -> Self {
        match mode {
            CommunicationMode::FullUnicast => 0b00,
            CommunicationMode::DerivedGroupcast => 0b01,
            CommunicationMode::CommissionedGroupcast => 0b10,
            CommunicationMode::LightweightUnicast => 0b11,
        }
    }
}

/// Derive the NWK alias source address for a GPD (GP spec A.3.6.3.3.1).
#[inline]
#[must_use = "the alias is only computed"]
pub const fn derive_alias(gpd: &GpdId) -> u16 {
    let [low0, low1, high0, high1] = gpd.low32().to_le_bytes();
    let low = u16::from_le_bytes([low0, low1]);
    if low != 0 && low <= ALIAS_LAST_VALID {
        return low;
    }
    let xored = low ^ u16::from_le_bytes([high0, high1]);
    if xored != 0 && xored <= ALIAS_LAST_VALID {
        return xored;
    }
    if low == 0 { ALIAS_OF_ZERO } else { low.wrapping_sub(ALIAS_RESERVED_STEP) }
}

/// Synthetic IEEE address used by sinks (zigpy) for `SrcID` GPDs: the
/// `SrcID` little-endian followed by four zero bytes.
#[inline]
#[must_use = "the address is only built"]
pub const fn src_id_ieee(src_id: u32) -> IeeeAddress {
    let [byte0, byte1, byte2, byte3] = src_id.to_le_bytes();
    [byte0, byte1, byte2, byte3, 0, 0, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::{
        GpdId,
        alias_seq::{
            BROADCAST_NOTIFICATION,
            COMMISSIONED_GROUPCAST,
            COMMISSIONING_NOTIFICATION,
            DERIVED_GROUPCAST,
            PAIRING_SEARCH,
            TUNNELING_STOP,
            derive,
        },
        derive_alias,
    };

    /// GP Basic 1.1.2 A.3.6.3.3.2, one line per forwarded command type.
    #[test]
    fn alias_sequence_offsets_match_gp_1_1_2() {
        let mac_seq = 0x05;
        assert_eq!(derive(mac_seq, DERIVED_GROUPCAST), 0x05);
        assert_eq!(derive(mac_seq, PAIRING_SEARCH), 0xFB);
        assert_eq!(derive(mac_seq, TUNNELING_STOP), 0xFA);
        assert_eq!(derive(mac_seq, COMMISSIONING_NOTIFICATION), 0xF9);
        assert_eq!(derive(mac_seq, COMMISSIONED_GROUPCAST), 0xFC);
        assert_eq!(derive(mac_seq, BROADCAST_NOTIFICATION), 0xF7);
    }

    #[test]
    fn alias_derivation_matches_spec_rules() {
        assert_eq!(derive_alias(&GpdId::SrcId(0x1234_5678)), 0x5678);
        // Low half 0 -> XOR with upper half.
        assert_eq!(derive_alias(&GpdId::SrcId(0x1234_0000)), 0x1234);
        // Low half reserved, XOR also reserved/zero.
        assert_eq!(derive_alias(&GpdId::SrcId(0x0000_0000)), 0x0007);
        // 0xFFF8 ^ 0xFFFF = 0x0007 (valid).
        assert_eq!(derive_alias(&GpdId::SrcId(0xFFFF_FFF8)), 0x0007);
        // 0xFFFF ^ 0x0000 = 0xFFFF (reserved) -> 0xFFFF - 8.
        assert_eq!(derive_alias(&GpdId::SrcId(0x0000_FFFF)), 0xFFF7);
        // 0xFFFA ^ 0xFFFA = 0 -> 0xFFFA - 8.
        assert_eq!(derive_alias(&GpdId::SrcId(0xFFFA_FFFA)), 0xFFF2);
    }

    #[test]
    fn ieee_endpoint_wildcards() {
        let one = GpdId::Ieee { ieee: [1, 2, 3, 4, 5, 6, 7, 8], endpoint: 1 };
        let any = GpdId::Ieee { ieee: [1, 2, 3, 4, 5, 6, 7, 8], endpoint: 0xFF };
        let other = GpdId::Ieee { ieee: [1, 2, 3, 4, 5, 6, 7, 8], endpoint: 2 };
        assert!(one.matches(&any));
        assert!(!one.matches(&other));
        assert!(!one.matches(&GpdId::SrcId(1)));
    }
}
