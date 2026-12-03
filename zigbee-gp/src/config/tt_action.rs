//! GP Translation Table Update action (options bits 3-4).

/// Add translations.
pub const ADD: u8 = 0b00;
/// Replace the translations of the same (GPD ID, GPD command,
/// endpoint, profile, cluster).
pub const REPLACE: u8 = 0b01;
/// Remove the translations of the same (GPD ID, GPD command, endpoint,
/// profile, cluster).
pub const REMOVE: u8 = 0b10;
