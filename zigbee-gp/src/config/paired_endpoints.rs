//! Special `NumberOfPairedEndpoints` values (`gecko_sdk`
//! `green-power-common.h`).

/// No paired endpoint: no translation for the GPD.
pub const NONE: u8 = 0x00;
/// Reserved.
pub const RESERVED: u8 = 0xFD;
/// The sink derives the endpoints.
pub const SINK_DERIVES: u8 = 0xFE;
/// All matching sink endpoints.
pub const ALL: u8 = 0xFF;
