//! ZCL data type system (ZCL Rev 8, Chapter 2.6).
//!
//! Defines every standard data type ID and a value enum for storing typed
//! attribute values in a `no_std` context.

use core::mem;

/// Maximum size (bytes) of an inline string/octet-string value.
pub const MAX_STRING_LEN: usize = 32;

/// Standard ZCL data type identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime casts it to its wire tag with `as`, which a non-exhaustive enum forbids; the switch to \
              `u8::from` belongs to the integration step"
)]
pub enum ZclDataType {
    NoData         = 0x00,
    Bool           = 0x10,
    Bitmap8        = 0x18,
    Bitmap16       = 0x19,
    Bitmap32       = 0x1B,
    Bitmap64       = 0x1F,
    U8             = 0x20,
    U16            = 0x21,
    U24            = 0x22,
    U32            = 0x23,
    U48            = 0x25,
    U64            = 0x27,
    I8             = 0x28,
    I16            = 0x29,
    I32            = 0x2B,
    I64            = 0x2F,
    Enum8          = 0x30,
    Enum16         = 0x31,
    Float16        = 0x38,
    Float32        = 0x39,
    Float64        = 0x3A,
    OctetString    = 0x41,
    CharString     = 0x42,
    OctetString16  = 0x43,
    CharString16   = 0x44,
    Array          = 0x48,
    Struct         = 0x4C,
    Set            = 0x50,
    Bag            = 0x51,
    TimeOfDay      = 0xE0,
    Date           = 0xE1,
    UtcTime        = 0xE2,
    ClusterId      = 0xE8,
    AttributeId    = 0xE9,
    BacNetOid      = 0xEA,
    IeeeAddr       = 0xF0,
    SecurityKey128 = 0xF1,
}

impl ZclDataType {
    /// Try to create a `ZclDataType` from its wire byte.
    #[inline]
    #[must_use = "the data type is only decoded"]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x00 => Some(Self::NoData),
            0x10 => Some(Self::Bool),
            0x18 => Some(Self::Bitmap8),
            0x19 => Some(Self::Bitmap16),
            0x1B => Some(Self::Bitmap32),
            0x1F => Some(Self::Bitmap64),
            0x20 => Some(Self::U8),
            0x21 => Some(Self::U16),
            0x22 => Some(Self::U24),
            0x23 => Some(Self::U32),
            0x25 => Some(Self::U48),
            0x27 => Some(Self::U64),
            0x28 => Some(Self::I8),
            0x29 => Some(Self::I16),
            0x2B => Some(Self::I32),
            0x2F => Some(Self::I64),
            0x30 => Some(Self::Enum8),
            0x31 => Some(Self::Enum16),
            0x38 => Some(Self::Float16),
            0x39 => Some(Self::Float32),
            0x3A => Some(Self::Float64),
            0x41 => Some(Self::OctetString),
            0x42 => Some(Self::CharString),
            0x43 => Some(Self::OctetString16),
            0x44 => Some(Self::CharString16),
            0x48 => Some(Self::Array),
            0x4C => Some(Self::Struct),
            0x50 => Some(Self::Set),
            0x51 => Some(Self::Bag),
            0xE0 => Some(Self::TimeOfDay),
            0xE1 => Some(Self::Date),
            0xE2 => Some(Self::UtcTime),
            0xE8 => Some(Self::ClusterId),
            0xE9 => Some(Self::AttributeId),
            0xEA => Some(Self::BacNetOid),
            0xF0 => Some(Self::IeeeAddr),
            0xF1 => Some(Self::SecurityKey128),
            _ => None,
        }
    }
}

const impl From<ZclDataType> for u8 {
    /// The data type tag on the wire (ZCL r8 Table 2-11).
    #[inline]
    fn from(data_type: ZclDataType) -> Self {
        match data_type {
            ZclDataType::NoData => 0x00,
            ZclDataType::Bool => 0x10,
            ZclDataType::Bitmap8 => 0x18,
            ZclDataType::Bitmap16 => 0x19,
            ZclDataType::Bitmap32 => 0x1B,
            ZclDataType::Bitmap64 => 0x1F,
            ZclDataType::U8 => 0x20,
            ZclDataType::U16 => 0x21,
            ZclDataType::U24 => 0x22,
            ZclDataType::U32 => 0x23,
            ZclDataType::U48 => 0x25,
            ZclDataType::U64 => 0x27,
            ZclDataType::I8 => 0x28,
            ZclDataType::I16 => 0x29,
            ZclDataType::I32 => 0x2B,
            ZclDataType::I64 => 0x2F,
            ZclDataType::Enum8 => 0x30,
            ZclDataType::Enum16 => 0x31,
            ZclDataType::Float16 => 0x38,
            ZclDataType::Float32 => 0x39,
            ZclDataType::Float64 => 0x3A,
            ZclDataType::OctetString => 0x41,
            ZclDataType::CharString => 0x42,
            ZclDataType::OctetString16 => 0x43,
            ZclDataType::CharString16 => 0x44,
            ZclDataType::Array => 0x48,
            ZclDataType::Struct => 0x4C,
            ZclDataType::Set => 0x50,
            ZclDataType::Bag => 0x51,
            ZclDataType::TimeOfDay => 0xE0,
            ZclDataType::Date => 0xE1,
            ZclDataType::UtcTime => 0xE2,
            ZclDataType::ClusterId => 0xE8,
            ZclDataType::AttributeId => 0xE9,
            ZclDataType::BacNetOid => 0xEA,
            ZclDataType::IeeeAddr => 0xF0,
            ZclDataType::SecurityKey128 => 0xF1,
        }
    }
}

/// Typed ZCL value matching the data type system.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ZclValue {
    /// 16-bit bitmap.
    Bitmap16(u16),
    /// 32-bit bitmap.
    Bitmap32(u32),
    /// 64-bit bitmap.
    Bitmap64(u64),
    /// 8-bit bitmap.
    Bitmap8(u8),
    /// Boolean.
    Bool(bool),
    /// Character string stored inline (length-prefixed on the wire).
    CharString(heapless::Vec<u8, MAX_STRING_LEN>),
    /// 16-bit enumeration.
    Enum16(u16),
    /// 8-bit enumeration.
    Enum8(u8),
    /// Semi-precision float, kept as raw IEEE 754 binary16 bits.
    Float16(u16),
    /// Single-precision float.
    Float32(f32),
    /// Double-precision float.
    Float64(f64),
    /// Signed 16-bit integer.
    I16(i16),
    /// Signed 32-bit integer.
    I32(i32),
    /// Signed 64-bit integer.
    I64(i64),
    /// Signed 8-bit integer.
    I8(i8),
    /// IEEE (EUI-64) address.
    IeeeAddr(u64),
    /// No data.
    NoData,
    /// Octet string stored inline (length-prefixed on the wire).
    OctetString(heapless::Vec<u8, MAX_STRING_LEN>),
    /// 128-bit security key.
    SecurityKey128([u8; 16]),
    /// Unsigned 16-bit integer.
    U16(u16),
    /// Unsigned 24-bit integer.
    U24(u32),
    /// Unsigned 32-bit integer.
    U32(u32),
    /// Unsigned 48-bit integer.
    U48(u64),
    /// Unsigned 64-bit integer.
    U64(u64),
    /// Unsigned 8-bit integer.
    U8(u8),
    /// UTC time (seconds since 2000-01-01).
    UtcTime(u32),
}

impl ZclValue {
    /// Return the ZCL data type tag for this value.
    #[inline]
    #[must_use = "the value is only queried"]
    pub const fn data_type(&self) -> ZclDataType {
        match *self {
            Self::NoData => ZclDataType::NoData,
            Self::Bool(_) => ZclDataType::Bool,
            Self::Bitmap8(_) => ZclDataType::Bitmap8,
            Self::Bitmap16(_) => ZclDataType::Bitmap16,
            Self::Bitmap32(_) => ZclDataType::Bitmap32,
            Self::Bitmap64(_) => ZclDataType::Bitmap64,
            Self::U8(_) => ZclDataType::U8,
            Self::U16(_) => ZclDataType::U16,
            Self::U24(_) => ZclDataType::U24,
            Self::U32(_) => ZclDataType::U32,
            Self::U48(_) => ZclDataType::U48,
            Self::U64(_) => ZclDataType::U64,
            Self::I8(_) => ZclDataType::I8,
            Self::I16(_) => ZclDataType::I16,
            Self::I32(_) => ZclDataType::I32,
            Self::I64(_) => ZclDataType::I64,
            Self::Enum8(_) => ZclDataType::Enum8,
            Self::Enum16(_) => ZclDataType::Enum16,
            Self::Float16(_) => ZclDataType::Float16,
            Self::Float32(_) => ZclDataType::Float32,
            Self::Float64(_) => ZclDataType::Float64,
            Self::OctetString(_) => ZclDataType::OctetString,
            Self::CharString(_) => ZclDataType::CharString,
            Self::UtcTime(_) => ZclDataType::UtcTime,
            Self::IeeeAddr(_) => ZclDataType::IeeeAddr,
            Self::SecurityKey128(_) => ZclDataType::SecurityKey128,
        }
    }

    /// Deserialize a ZCL value of a known type from a buffer.
    /// Returns `(value, bytes_consumed)`.
    #[inline]
    #[must_use = "the value is only parsed"]
    pub fn deserialize(dt: ZclDataType, data: &[u8]) -> Option<(Self, usize)> {
        if !is_data_type_enabled(dt) {
            return None;
        }
        if matches!(dt, ZclDataType::OctetString | ZclDataType::CharString) {
            let (&len, after_len) = data.split_first()?;
            let bytes = heapless::Vec::from_slice(after_len.get(..len.widen::<usize>())?).ok()?;
            let value = if dt == ZclDataType::OctetString { Self::OctetString(bytes) } else { Self::CharString(bytes) };
            return Some((value, len.widen::<usize>().saturating_add(1)));
        }
        // Fixed-size types: read `width` little-endian bytes.
        let width = data_type_size(dt)?;
        let bytes = data.get(..width)?;
        if dt == ZclDataType::SecurityKey128 {
            return Some((Self::SecurityKey128(bytes.try_into().ok()?), 16));
        }
        let mut le = [0_u8; 8];
        le.get_mut(..width)?.copy_from_slice(bytes);
        let raw = u64::from_le_bytes(le);
        let value = match dt {
            ZclDataType::NoData => Self::NoData,
            ZclDataType::Bool => Self::Bool(raw != 0),
            ZclDataType::U8 => Self::U8(raw.truncate()),
            ZclDataType::Enum8 => Self::Enum8(raw.truncate()),
            ZclDataType::Bitmap8 => Self::Bitmap8(raw.truncate()),
            ZclDataType::I8 => Self::I8(raw.truncate::<u8>().cast_signed()),
            ZclDataType::U16 => Self::U16(raw.truncate()),
            ZclDataType::Enum16 => Self::Enum16(raw.truncate()),
            ZclDataType::Bitmap16 => Self::Bitmap16(raw.truncate()),
            ZclDataType::Float16 => Self::Float16(raw.truncate()),
            ZclDataType::I16 => Self::I16(raw.truncate::<u16>().cast_signed()),
            ZclDataType::U24 => Self::U24(raw.truncate()),
            ZclDataType::U32 => Self::U32(raw.truncate()),
            ZclDataType::Bitmap32 => Self::Bitmap32(raw.truncate()),
            ZclDataType::UtcTime => Self::UtcTime(raw.truncate()),
            ZclDataType::I32 => Self::I32(raw.truncate::<u32>().cast_signed()),
            ZclDataType::U48 => Self::U48(raw),
            ZclDataType::U64 => Self::U64(raw),
            ZclDataType::Bitmap64 => Self::Bitmap64(raw),
            ZclDataType::IeeeAddr => Self::IeeeAddr(raw),
            ZclDataType::I64 => Self::I64(raw.cast_signed()),
            // Other fixed-size types (ClusterId, AttributeId, TimeOfDay,
            // Date, BACnet OID) have no inline representation; the floats
            // and the strings were handled above.
            ZclDataType::Float32
            | ZclDataType::Float64
            | ZclDataType::OctetString
            | ZclDataType::CharString
            | ZclDataType::OctetString16
            | ZclDataType::CharString16
            | ZclDataType::Array
            | ZclDataType::Struct
            | ZclDataType::Set
            | ZclDataType::Bag
            | ZclDataType::TimeOfDay
            | ZclDataType::Date
            | ZclDataType::ClusterId
            | ZclDataType::AttributeId
            | ZclDataType::BacNetOid
            | ZclDataType::SecurityKey128 => return None,
        };
        Some((value, width))
    }

    /// Check if the absolute difference between `self` and `other` reaches a
    /// reportable-change threshold (ZCL r8 §2.5.7.1.7).
    ///
    /// Used by the reporting engine for `reportable_change` comparison.
    /// Returns `true` if `self != other` and `|self - other| >= |threshold|`.
    /// The reportable change is a magnitude: a negative signed threshold is
    /// interpreted by its absolute value. For non-numeric or mismatched types,
    /// returns `true` if the values differ.
    #[inline]
    #[must_use = "the values are only compared"]
    pub fn exceeds_threshold(&self, other: &Self, threshold: &Self) -> bool {
        let kind = mem::discriminant(self);
        let same_type = kind == mem::discriminant(other) && kind == mem::discriminant(threshold);
        if same_type
            && let (Some((current, signed)), Some((previous, _)), Some((change, _))) =
                (self.int_bits(), other.int_bits(), threshold.int_bits())
        {
            let (diff, magnitude) = if signed {
                (current.cast_signed().abs_diff(previous.cast_signed()), change.cast_signed().unsigned_abs())
            } else {
                (current.abs_diff(previous), change)
            };
            return diff != 0 && diff >= magnitude;
        }
        match (self, other) {
            (&Self::Float32(current), &Self::Float32(previous)) => current.to_bits() != previous.to_bits(),
            (&Self::Float64(current), &Self::Float64(previous)) => current.to_bits() != previous.to_bits(),
            (&Self::Float32(_) | &Self::Float64(_), _) | (_, &Self::Float32(_) | &Self::Float64(_)) => true,
            // For non-numeric or mismatched types, any difference triggers
            _ => self != other,
        }
    }

    /// Little-endian bytes and width of a fixed-size value; a width of 0 for
    /// `NoData` and the strings.
    const fn fixed_le(&self) -> ([u8; 16], usize) {
        let (bits, width): (u64, usize) = match *self {
            Self::SecurityKey128(key) => return (key, 16),
            Self::Bool(value) => (u64::from(value), 1),
            Self::U8(value) | Self::Enum8(value) | Self::Bitmap8(value) => (value.widen(), 1),
            Self::I8(value) => (value.cast_unsigned().widen(), 1),
            Self::U16(value) | Self::Enum16(value) | Self::Bitmap16(value) | Self::Float16(value) => (value.widen(), 2),
            Self::I16(value) => (value.cast_unsigned().widen(), 2),
            Self::U24(value) => (value.widen(), 3),
            Self::U32(value) | Self::UtcTime(value) | Self::Bitmap32(value) => (value.widen(), 4),
            Self::I32(value) => (value.cast_unsigned().widen(), 4),
            Self::Float32(value) => (value.to_bits().widen(), 4),
            Self::U48(value) => (value, 6),
            Self::U64(value) | Self::IeeeAddr(value) | Self::Bitmap64(value) => (value, 8),
            Self::I64(value) => (value.cast_unsigned(), 8),
            Self::Float64(value) => (value.to_bits(), 8),
            Self::NoData | Self::OctetString(_) | Self::CharString(_) => (0, 0),
        };
        (bits.widen::<u128>().to_le_bytes(), width)
    }

    /// Integer value (sign-extended to 64 bits for signed types) and
    /// signedness, for reportable-change comparison.
    const fn int_bits(&self) -> Option<(u64, bool)> {
        Some(match *self {
            Self::U8(value) => (value.widen(), false),
            Self::U16(value) => (value.widen(), false),
            Self::U24(value) | Self::U32(value) | Self::UtcTime(value) => (value.widen(), false),
            Self::U48(value) | Self::U64(value) => (value, false),
            Self::I8(value) => (value.widen::<i64>().cast_unsigned(), true),
            Self::I16(value) => (value.widen::<i64>().cast_unsigned(), true),
            Self::I32(value) => (value.widen::<i64>().cast_unsigned(), true),
            Self::I64(value) => (value.cast_unsigned(), true),
            Self::Bitmap16(_)
            | Self::Bitmap32(_)
            | Self::Bitmap64(_)
            | Self::Bitmap8(_)
            | Self::Bool(_)
            | Self::CharString(_)
            | Self::Enum16(_)
            | Self::Enum8(_)
            | Self::Float16(_)
            | Self::Float32(_)
            | Self::Float64(_)
            | Self::IeeeAddr(_)
            | Self::NoData
            | Self::OctetString(_)
            | Self::SecurityKey128(_) => return None,
        })
    }

    /// Serialize this value to a buffer (little-endian, ZCL wire format).
    /// Returns the number of bytes written, or 0 (nothing written) when the
    /// buffer is too small. Never panics.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize { self.try_serialize(buf).unwrap_or(0) }

    /// The bytes of a string value, `None` for the other types.
    #[expect(
        clippy::pattern_type_mismatch,
        reason = "`ref_patterns` and `needless_borrowed_reference` reject the explicit \
                  `&Self::OctetString(ref bytes)`, so the string borrows through the default binding mode"
    )]
    const fn string_bytes(&self) -> Option<&heapless::Vec<u8, MAX_STRING_LEN>> {
        if let Self::OctetString(bytes) | Self::CharString(bytes) = self { Some(bytes) } else { None }
    }

    /// Serialize this value to `buf` (little-endian, ZCL wire format).
    ///
    /// Returns `None` without writing anything if `buf` is shorter than
    /// [`wire_len`](Self::wire_len).
    #[inline]
    pub fn try_serialize(&self, buf: &mut [u8]) -> Option<usize> {
        let fixed;
        // (length prefix, payload)
        let (length_prefix, payload): (Option<u8>, &[u8]) = if let Some(bytes) = self.string_bytes() {
            // A string holds at most `MAX_STRING_LEN` (32) bytes.
            (Some(bytes.len().truncate()), bytes)
        } else {
            let (bytes, width) = self.fixed_le();
            fixed = bytes;
            (None, fixed.get(..width)?)
        };
        let total = usize::from(length_prefix.is_some()).saturating_add(payload.len());
        let out = buf.get_mut(..total)?;
        let payload_out = match length_prefix {
            Some(len) => {
                let (first, rest) = out.split_first_mut()?;
                *first = len;
                rest
            },
            None => out,
        };
        payload_out.copy_from_slice(payload);
        Some(total)
    }

    /// Number of bytes this value occupies on the wire (excluding the
    /// data-type tag).
    #[inline]
    #[must_use = "the value is only measured"]
    pub const fn wire_len(&self) -> usize {
        if let Some(bytes) = self.string_bytes() { bytes.len().saturating_add(1) } else { self.fixed_le().1 }
    }
}

/// Return the fixed wire size (in bytes) for a data type, or `None` for
/// variable-length types.
#[inline]
#[must_use = "the size is only looked up"]
pub const fn data_type_size(dt: ZclDataType) -> Option<usize> {
    // The discriminant is the ZCL type tag (ZCL r8 Table 2-11). Tags
    // 0x08..=0x37 (dataN, bool, bitmapN, uintN, intN, enumN) encode the
    // width in their low three bits; the remaining fixed-size tags are
    // listed explicitly. Every other tag is variable length.
    let tag = u8::from(dt);
    Some(match tag {
        0x00 => 0,
        0x08..=0x37 => (tag & 7).widen::<usize>().saturating_add(1),
        0x38 | 0xE8 | 0xE9 => 2, // semi; cluster/attribute ID
        0x39 | 0xE0..=0xEA => 4, // single; ToD, date, UTC, BACnet OID
        0x3A | 0xF0 => 8,        // double; EUI64
        0xF1 => 16,              // key128
        _ => return None,
    })
}

/// Whether support for this data type is enabled in the current build.
#[inline]
#[must_use = "the data type is only queried"]
pub const fn is_data_type_enabled(dt: ZclDataType) -> bool {
    !matches!(dt, ZclDataType::Float32 | ZclDataType::Float64)
}

/// Convenience free function: serialize a value into `buf`.
/// Returns the number of bytes written.
#[inline]
pub fn serialize_value(val: &ZclValue, buf: &mut [u8]) -> usize { val.serialize(buf) }

/// Convenience free function: parse a value of a known type from `data`.
/// Returns `(value, bytes_consumed)`.
#[inline]
#[must_use = "the value is only parsed"]
pub fn parse_value(data_type: ZclDataType, data: &[u8]) -> Option<(ZclValue, usize)> {
    ZclValue::deserialize(data_type, data)
}

/// Whether a data type is "analog" (supports reportable change thresholds).
#[inline]
#[must_use = "the data type is only queried"]
pub const fn is_analog_type(dt: ZclDataType) -> bool {
    matches!(
        dt,
        ZclDataType::U8
            | ZclDataType::U16
            | ZclDataType::U24
            | ZclDataType::U32
            | ZclDataType::U48
            | ZclDataType::U64
            | ZclDataType::I8
            | ZclDataType::I16
            | ZclDataType::I32
            | ZclDataType::I64
            | ZclDataType::Float16
            | ZclDataType::Float32
            | ZclDataType::Float64
            | ZclDataType::UtcTime
            | ZclDataType::TimeOfDay
            | ZclDataType::Date
    )
}

/// Whether a data type is "discrete" (does not support reportable change).
#[inline]
#[must_use = "the data type is only queried"]
pub const fn is_discrete_type(dt: ZclDataType) -> bool { !is_analog_type(dt) }

#[cfg(test)]
mod tests {
    use super::{ZclDataType, ZclValue, is_data_type_enabled};

    #[test]
    fn data_type_size_matches_zcl_table() {
        let fixed = [
            (ZclDataType::NoData, 0),
            (ZclDataType::Bool, 1),
            (ZclDataType::Bitmap8, 1),
            (ZclDataType::Bitmap16, 2),
            (ZclDataType::Bitmap32, 4),
            (ZclDataType::Bitmap64, 8),
            (ZclDataType::U8, 1),
            (ZclDataType::U16, 2),
            (ZclDataType::U24, 3),
            (ZclDataType::U32, 4),
            (ZclDataType::U48, 6),
            (ZclDataType::U64, 8),
            (ZclDataType::I8, 1),
            (ZclDataType::I16, 2),
            (ZclDataType::I32, 4),
            (ZclDataType::I64, 8),
            (ZclDataType::Enum8, 1),
            (ZclDataType::Enum16, 2),
            (ZclDataType::Float16, 2),
            (ZclDataType::Float32, 4),
            (ZclDataType::Float64, 8),
            (ZclDataType::TimeOfDay, 4),
            (ZclDataType::Date, 4),
            (ZclDataType::UtcTime, 4),
            (ZclDataType::ClusterId, 2),
            (ZclDataType::AttributeId, 2),
            (ZclDataType::BacNetOid, 4),
            (ZclDataType::IeeeAddr, 8),
            (ZclDataType::SecurityKey128, 16),
        ];
        for (dt, n) in fixed {
            assert_eq!(super::data_type_size(dt), Some(n), "{dt:?}");
        }
        for dt in [
            ZclDataType::OctetString,
            ZclDataType::CharString,
            ZclDataType::OctetString16,
            ZclDataType::CharString16,
            ZclDataType::Array,
            ZclDataType::Struct,
            ZclDataType::Set,
            ZclDataType::Bag,
        ] {
            assert_eq!(super::data_type_size(dt), None, "{dt:?}");
        }
    }

    #[test]
    fn serialize_never_panics_on_short_buffers() {
        let mut long = heapless::Vec::new();
        assert_ok!(long.extend_from_slice(&[b'x'; super::MAX_STRING_LEN]));
        let values = [
            ZclValue::NoData,
            ZclValue::Bool(true),
            ZclValue::U8(1),
            ZclValue::I16(-2),
            ZclValue::U24(0x0012_3456),
            ZclValue::I32(-3),
            ZclValue::U48(0x1234_5678_9ABC),
            ZclValue::I64(-4),
            ZclValue::Float16(0x3C00),
            ZclValue::Float32(1.5),
            ZclValue::Float64(2.5),
            ZclValue::IeeeAddr(5),
            ZclValue::SecurityKey128([7; 16]),
            ZclValue::CharString(long.clone()),
            ZclValue::OctetString(long),
        ];
        for value in &values {
            let len = value.wire_len();
            for short in 0..len {
                let mut buf = [0xAA_u8; 64];
                let part = assert_some!(buf.get_mut(..short));
                assert_eq!(value.try_serialize(part), None);
                assert_eq!(value.serialize(part), 0);
                assert!(buf.iter().all(|&byte| byte == 0xAA), "partial write for {value:?}");
            }
            let mut buf = [0_u8; 64];
            let wire = assert_some!(buf.get_mut(..len));
            assert_eq!(value.try_serialize(wire), Some(len));
            if super::is_data_type_enabled(value.data_type()) && *value != ZclValue::NoData {
                let (back, used) = assert_some!(ZclValue::deserialize(value.data_type(), wire));
                assert_eq!(used, len);
                assert_eq!(&back, value);
            }
        }
    }

    #[test]
    fn integer_thresholds_cover_all_widths_and_signed_magnitudes() {
        // U24 / U48 / I64 / UtcTime used to fall back to `!=`.
        assert!(!ZclValue::U24(100).exceeds_threshold(&ZclValue::U24(99), &ZclValue::U24(10)));
        assert!(ZclValue::U24(110).exceeds_threshold(&ZclValue::U24(100), &ZclValue::U24(10)));
        assert!(!ZclValue::U48(1_000_001).exceeds_threshold(&ZclValue::U48(1_000_000), &ZclValue::U48(100)));
        assert!(ZclValue::U48(1_000_100).exceeds_threshold(&ZclValue::U48(1_000_000), &ZclValue::U48(100)));
        assert!(!ZclValue::I64(-5).exceeds_threshold(&ZclValue::I64(-4), &ZclValue::I64(2)));
        assert!(ZclValue::I64(i64::MIN).exceeds_threshold(&ZclValue::I64(i64::MAX), &ZclValue::I64(2)));
        assert!(!ZclValue::UtcTime(5).exceeds_threshold(&ZclValue::UtcTime(4), &ZclValue::UtcTime(60)));
        // Negative signed thresholds are magnitudes, not huge unsigned casts.
        assert!(ZclValue::I8(-10).exceeds_threshold(&ZclValue::I8(0), &ZclValue::I8(-5)));
        assert!(!ZclValue::I8(-4).exceeds_threshold(&ZclValue::I8(0), &ZclValue::I8(-5)));
        assert!(ZclValue::I16(100).exceeds_threshold(&ZclValue::I16(-100), &ZclValue::I16(-200)));
        assert!(ZclValue::I32(-7).exceeds_threshold(&ZclValue::I32(0), &ZclValue::I32(-7)));
        assert!(ZclValue::I8(127).exceeds_threshold(&ZclValue::I8(-128), &ZclValue::I8(-128)));
        // A zero threshold reports any change, but never an unchanged value.
        assert!(!ZclValue::U16(5).exceeds_threshold(&ZclValue::U16(5), &ZclValue::U16(0)));
        assert!(ZclValue::U16(6).exceeds_threshold(&ZclValue::U16(5), &ZclValue::U16(0)));
    }

    #[test]
    fn float16_is_decoded_consistently_with_analog_classification() {
        assert!(super::is_analog_type(ZclDataType::Float16));
        let (value, len) = assert_some!(ZclValue::deserialize(ZclDataType::Float16, &[0x00, 0x3C]));
        assert_eq!((value.clone(), len), (ZclValue::Float16(0x3C00), 2));
        assert_eq!(value.data_type(), ZclDataType::Float16);
        // 1.0 -> 2.0 crosses 0.5; 1.0 -> 1.0 does not.
        assert!(ZclValue::Float16(0x4000).exceeds_threshold(&ZclValue::Float16(0x3C00), &ZclValue::Float16(0x3800)));
        assert!(!ZclValue::Float16(0x3C00).exceeds_threshold(&ZclValue::Float16(0x3C00), &ZclValue::Float16(0x3800)));
    }

    #[test]
    fn disabled_float32_rejects_wire_values_without_losing_public_variant() {
        assert!(!is_data_type_enabled(ZclDataType::Float32));
        assert!(ZclValue::deserialize(ZclDataType::Float32, &[0, 0, 0, 0]).is_none());
        assert!(ZclValue::Float32(2.0).exceeds_threshold(&ZclValue::Float32(1.0), &ZclValue::Float32(0.5)));
    }

    #[test]
    fn disabled_float64_rejects_wire_values_without_losing_public_variant() {
        assert!(!is_data_type_enabled(ZclDataType::Float64));
        assert!(ZclValue::deserialize(ZclDataType::Float64, &[0; 8]).is_none());
        assert!(!ZclValue::Float64(1.0).exceeds_threshold(&ZclValue::Float64(1.0), &ZclValue::Float64(0.5)));
    }
}
