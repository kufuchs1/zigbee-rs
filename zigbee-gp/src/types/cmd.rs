//! GPD command identifiers (GP spec Table 48/49).

/// Identify.
pub const IDENTIFY: u8 = 0x00;
/// Off.
pub const OFF: u8 = 0x20;
/// On.
pub const ON: u8 = 0x21;
/// Toggle.
pub const TOGGLE: u8 = 0x22;
/// Release.
pub const RELEASE: u8 = 0x23;
/// Press 1 of 1.
pub const PRESS_1_OF_1: u8 = 0x60;
/// Release 1 of 1.
pub const RELEASE_1_OF_1: u8 = 0x61;
/// Attribute reporting.
pub const ATTRIBUTE_REPORTING: u8 = 0xA0;
/// Manufacturer-specific attribute reporting.
pub const MFR_ATTRIBUTE_REPORTING: u8 = 0xA1;
/// Multi-cluster reporting.
pub const MULTI_CLUSTER_REPORTING: u8 = 0xA2;
/// Manufacturer-specific multi-cluster reporting.
pub const MFR_MULTI_CLUSTER_REPORTING: u8 = 0xA3;
/// Commissioning (GPD → GPP).
pub const COMMISSIONING: u8 = 0xE0;
/// Decommissioning (GPD → GPP).
pub const DECOMMISSIONING: u8 = 0xE1;
/// Success (GPD → GPP).
pub const SUCCESS: u8 = 0xE2;
/// Channel Request (GPD → GPP).
pub const CHANNEL_REQUEST: u8 = 0xE3;
/// Application Description (GPD → GPP).
pub const APPLICATION_DESCRIPTION: u8 = 0xE4;
/// Commissioning Reply (GPP → GPD).
pub const COMMISSIONING_REPLY: u8 = 0xF0;
/// Write Attributes (GPP → GPD).
pub const WRITE_ATTRIBUTES: u8 = 0xF1;
/// Read Attributes (GPP → GPD).
pub const READ_ATTRIBUTES: u8 = 0xF2;
/// Channel Configuration (GPP → GPD).
pub const CHANNEL_CONFIGURATION: u8 = 0xF3;
/// ZCL tunnelling to the GPD.
pub const ZCL_TUNNELING_TO_GPD: u8 = 0xF6;

/// Whether `id` is a commissioning-related command handled only in
/// commissioning mode (0xE0-0xE3).
#[inline]
#[must_use = "the command is only classified"]
pub const fn is_commissioning(id: u8) -> bool {
    matches!(id, COMMISSIONING | DECOMMISSIONING | SUCCESS | CHANNEL_REQUEST)
}

/// Whether `id` belongs to the GPP → GPD range (0xF0-0xFF).
#[inline]
#[must_use = "the command is only classified"]
pub const fn is_to_gpd(id: u8) -> bool { id >= 0xF0 }
