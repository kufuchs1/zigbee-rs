//! `gpsCommissioningExitMode` bits (`GpSinkCommissioningModeExitMode`).

/// Leave on the first successful pairing.
pub const ON_FIRST_PAIRING: u8 = 0x02;
/// Leave on an explicit exit (GP Proxy Commissioning Mode exit).
pub const ON_PROXY_COMMISSIONING_MODE_EXIT: u8 = 0x04;
/// Leave sink commissioning mode when the commissioning window expires.
pub const ON_WINDOW_EXPIRATION: u8 = 0x01;
