//! Zigbee Cluster Library (ZCL) implementation for Zigbee PRO R22 / ZCL Rev 8.
//!
//! This crate provides a `#![no_std]` ZCL layer with frame parsing, foundation
//! commands, data types, attribute storage, reporting, and the cluster
//! implementations the runtime serves (Basic, Identify, Groups, Scenes, On/Off,
//! Poll Control, IAS Zone; Temperature Measurement as the reporting test
//! fixture). All collections use `heapless` — no heap
//! allocation. Floating-point values are not supported: incoming values of a
//! float type are rejected with `InvalidDataType`.

#![no_std]
// Const trait implementations of the standard library, so that const
// functions use `?`, the methods of Option and Result with const closures,
// `From`, `Ord`, slice ranges and `RangeInclusive::contains` like the rest of
// the code: the frame header queries, the attribute write check and the group
// ID checks are const functions. The wire codes of the enums
// (`From<_> for u8`) and `==` on the data type, the status and the frame type
// (`derive_const`) in const functions. Integer conversions that cannot lose
// bits (`widen`) or keep the low bits on purpose (`truncate`), also in constant
// contexts (`integer_widen_truncate`).
#![feature(
    const_closures,
    const_cmp,
    const_convert,
    const_index,
    const_option_ops,
    const_range,
    const_result_trait_fn,
    const_trait_impl,
    const_try,
    derive_const,
    integer_widen_truncate
)]

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;

pub mod attribute;
pub mod clusters;
pub mod data_types;
pub mod foundation;
pub mod frame;

/// A 16-bit Zigbee Cluster identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the stack crates build and destructure the identifier as `ClusterId(n)`"
)]
pub struct ClusterId(pub u16);

impl ClusterId {
    pub const ALARMS: Self = Self(0x0009);
    pub const ANALOG_INPUT: Self = Self(0x000C);
    pub const ANALOG_OUTPUT: Self = Self(0x000D);
    pub const ANALOG_VALUE: Self = Self(0x000E);
    pub const BALLAST_CONFIG: Self = Self(0x0301);
    // General
    pub const BASIC: Self = Self(0x0000);
    pub const BINARY_INPUT: Self = Self(0x000F);
    pub const BINARY_OUTPUT: Self = Self(0x0010);
    pub const BINARY_VALUE: Self = Self(0x0011);
    pub const CARBON_DIOXIDE: Self = Self(0x040D);
    // Lighting
    pub const COLOR_CONTROL: Self = Self(0x0300);
    pub const DEVICE_TEMP_CONFIG: Self = Self(0x0002);
    pub const DIAGNOSTICS: Self = Self(0x0B05);
    // Closures
    pub const DOOR_LOCK: Self = Self(0x0101);
    pub const ELECTRICAL_MEASUREMENT: Self = Self(0x0B04);
    pub const FAN_CONTROL: Self = Self(0x0202);
    pub const FLOW_MEASUREMENT: Self = Self(0x0404);
    pub const GREEN_POWER: Self = Self(0x0021);
    pub const GROUPS: Self = Self(0x0004);
    pub const HUMIDITY: Self = Self(0x0405);
    pub const IAS_ACE: Self = Self(0x0501);
    pub const IAS_WD: Self = Self(0x0502);
    // Security
    pub const IAS_ZONE: Self = Self(0x0500);
    pub const IDENTIFY: Self = Self(0x0003);
    // Measurement & Sensing
    pub const ILLUMINANCE: Self = Self(0x0400);
    pub const ILLUMINANCE_LEVEL_SENSING: Self = Self(0x0401);
    pub const LEVEL_CONTROL: Self = Self(0x0008);
    // Smart Energy
    pub const METERING: Self = Self(0x0702);
    pub const MULTISTATE_INPUT: Self = Self(0x0012);
    pub const OCCUPANCY: Self = Self(0x0406);
    pub const ON_OFF: Self = Self(0x0006);
    pub const ON_OFF_SWITCH_CONFIG: Self = Self(0x0007);
    pub const OTA_UPGRADE: Self = Self(0x0019);
    pub const PM25_MEASUREMENT: Self = Self(0x042A);
    pub const POLL_CONTROL: Self = Self(0x0020);
    pub const POWER_CONFIG: Self = Self(0x0001);
    pub const PRESSURE: Self = Self(0x0403);
    pub const SCENES: Self = Self(0x0005);
    pub const SOIL_MOISTURE: Self = Self(0x0408);
    pub const TEMPERATURE: Self = Self(0x0402);
    // HVAC
    pub const THERMOSTAT: Self = Self(0x0201);
    pub const THERMOSTAT_UI: Self = Self(0x0204);
    pub const TIME: Self = Self(0x000A);
    pub const TOUCHLINK: Self = Self(0x1000);
    pub const WINDOW_COVERING: Self = Self(0x0102);
}

/// A 16-bit application device identifier from the endpoint's profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(clippy::exhaustive_structs, reason = "zigbee-runtime builds the identifier as `DeviceId(n)`")]
pub struct DeviceId(pub u16);

impl DeviceId {
    pub const COLOR_TEMPERATURE_LIGHT: Self = Self(0x010C);
    // Home Automation profile device IDs.
    pub const COMBINED_INTERFACE: Self = Self(0x0007);
    pub const DIMMABLE_LIGHT: Self = Self(0x0101);
    pub const HOME_GATEWAY: Self = Self(0x0050);
    pub const IAS_ZONE: Self = Self(0x0402);
    pub const MAINS_POWER_OUTLET: Self = Self(0x0009);
    pub const OCCUPANCY_SENSOR: Self = Self(0x0107);
    pub const ON_OFF_LIGHT: Self = Self(0x0100);
    pub const RANGE_EXTENDER: Self = Self(0x0008);
    pub const SIMPLE_SENSOR: Self = Self(0x000C);
    pub const TEMPERATURE_SENSOR: Self = Self(0x0302);
    pub const THERMOSTAT: Self = Self(0x0301);
}

/// A 16-bit ZCL attribute identifier, scoped to a cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the stack crates build and destructure the identifier as `AttributeId(n)`"
)]
pub struct AttributeId(pub u16);

/// An 8-bit ZCL command identifier, scoped to a cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the stack crates build and destructure the identifier as `CommandId(n)`"
)]
pub struct CommandId(pub u8);

/// Direction of a cluster command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a command goes one of two ways (ZCL r8 §2.4.1.1.3); zigbee-runtime matches both without a wildcard arm"
)]
pub enum ClusterDirection {
    /// Client-to-server (e.g. a remote sending On/Off to a light).
    ClientToServer,
    /// Server-to-client (e.g. a light reporting its state).
    ServerToClient,
}

/// Standard ZCL status codes (ZCL Rev 8, Table 2-12).
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ZclStatus {
    Success              = 0x00,
    Failure              = 0x01,
    NotAuthorized        = 0x7E,
    ReservedFieldNotZero = 0x7F,
    MalformedCommand     = 0x80,
    UnsupClusterCommand  = 0x81,
    UnsupGeneralCommand  = 0x82,
    UnsupManufacturerClusterCommand = 0x83,
    UnsupManufacturerGeneralCommand = 0x84,
    InvalidField         = 0x85,
    UnsupportedAttribute = 0x86,
    InvalidValue         = 0x87,
    ReadOnly             = 0x88,
    InsufficientSpace    = 0x89,
    DuplicateExists      = 0x8A,
    NotFound             = 0x8B,
    UnreportableAttribute = 0x8C,
    InvalidDataType      = 0x8D,
    InvalidSelector      = 0x8E,
    WriteOnly            = 0x8F,
    InconsistentStartupState = 0x90,
    DefinedOutOfBand     = 0x91,
    Inconsistent         = 0x92,
    ActionDenied         = 0x93,
    Timeout              = 0x94,
    Abort                = 0x95,
    InvalidImage         = 0x96,
    WaitForData          = 0x97,
    NoImageAvailable     = 0x98,
    RequireMoreImage     = 0x99,
    NotificationPending  = 0x9A,
    HardwareFailure      = 0xC0,
    SoftwareFailure      = 0xC1,
    CalibrationError     = 0xC2,
    UnsupportedCluster   = 0xC3,
}

impl ZclStatus {
    /// Create a `ZclStatus` from its wire value; an unknown value is a
    /// `Failure`.
    #[inline]
    #[must_use = "the status is only decoded"]
    pub const fn from_u8(val: u8) -> Self {
        match val {
            0x00 => Self::Success,
            0x7E => Self::NotAuthorized,
            0x7F => Self::ReservedFieldNotZero,
            0x80 => Self::MalformedCommand,
            0x81 => Self::UnsupClusterCommand,
            0x82 => Self::UnsupGeneralCommand,
            0x83 => Self::UnsupManufacturerClusterCommand,
            0x84 => Self::UnsupManufacturerGeneralCommand,
            0x85 => Self::InvalidField,
            0x86 => Self::UnsupportedAttribute,
            0x87 => Self::InvalidValue,
            0x88 => Self::ReadOnly,
            0x89 => Self::InsufficientSpace,
            0x8A => Self::DuplicateExists,
            0x8B => Self::NotFound,
            0x8C => Self::UnreportableAttribute,
            0x8D => Self::InvalidDataType,
            0x8E => Self::InvalidSelector,
            0x8F => Self::WriteOnly,
            0x90 => Self::InconsistentStartupState,
            0x91 => Self::DefinedOutOfBand,
            0x92 => Self::Inconsistent,
            0x93 => Self::ActionDenied,
            0x94 => Self::Timeout,
            0x95 => Self::Abort,
            0x96 => Self::InvalidImage,
            0x97 => Self::WaitForData,
            0x98 => Self::NoImageAvailable,
            0x99 => Self::RequireMoreImage,
            0x9A => Self::NotificationPending,
            0xC0 => Self::HardwareFailure,
            0xC1 => Self::SoftwareFailure,
            0xC2 => Self::CalibrationError,
            0xC3 => Self::UnsupportedCluster,
            _ => Self::Failure,
        }
    }
}

const impl From<ZclStatus> for u8 {
    /// The status code on the wire (ZCL r8 Table 2-12).
    #[inline]
    fn from(status: ZclStatus) -> Self {
        match status {
            ZclStatus::Success => 0x00,
            ZclStatus::Failure => 0x01,
            ZclStatus::NotAuthorized => 0x7E,
            ZclStatus::ReservedFieldNotZero => 0x7F,
            ZclStatus::MalformedCommand => 0x80,
            ZclStatus::UnsupClusterCommand => 0x81,
            ZclStatus::UnsupGeneralCommand => 0x82,
            ZclStatus::UnsupManufacturerClusterCommand => 0x83,
            ZclStatus::UnsupManufacturerGeneralCommand => 0x84,
            ZclStatus::InvalidField => 0x85,
            ZclStatus::UnsupportedAttribute => 0x86,
            ZclStatus::InvalidValue => 0x87,
            ZclStatus::ReadOnly => 0x88,
            ZclStatus::InsufficientSpace => 0x89,
            ZclStatus::DuplicateExists => 0x8A,
            ZclStatus::NotFound => 0x8B,
            ZclStatus::UnreportableAttribute => 0x8C,
            ZclStatus::InvalidDataType => 0x8D,
            ZclStatus::InvalidSelector => 0x8E,
            ZclStatus::WriteOnly => 0x8F,
            ZclStatus::InconsistentStartupState => 0x90,
            ZclStatus::DefinedOutOfBand => 0x91,
            ZclStatus::Inconsistent => 0x92,
            ZclStatus::ActionDenied => 0x93,
            ZclStatus::Timeout => 0x94,
            ZclStatus::Abort => 0x95,
            ZclStatus::InvalidImage => 0x96,
            ZclStatus::WaitForData => 0x97,
            ZclStatus::NoImageAvailable => 0x98,
            ZclStatus::RequireMoreImage => 0x99,
            ZclStatus::NotificationPending => 0x9A,
            ZclStatus::HardwareFailure => 0xC0,
            ZclStatus::SoftwareFailure => 0xC1,
            ZclStatus::CalibrationError => 0xC2,
            ZclStatus::UnsupportedCluster => 0xC3,
        }
    }
}
