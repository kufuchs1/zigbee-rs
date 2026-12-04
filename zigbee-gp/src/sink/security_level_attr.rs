//! `gpsSecurityLevel` bits (GP 1.1 sink attribute 0x0005, as evaluated by
//! `gecko_sdk` `gpCommissioningNotificationCommissioningGpdf`).

/// Involve the Trust Center: GPD commissioning is refused while set,
/// unless this sink is the Trust Center (`involve-tc`; without the
/// feature it is refused unconditionally and cannot be written).
pub const INVOLVE_TC: u8 = 0x08;
/// Minimal GPD security level accepted at commissioning.
pub const MINIMAL_LEVEL_MASK: u8 = 0x03;
/// A GPD key sent at commissioning must be TC-LK protected.
pub const PROTECTION_WITH_GP_LINK_KEY: u8 = 0x04;
