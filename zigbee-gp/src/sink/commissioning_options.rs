//! GP Sink Commissioning Mode options (`GpSinkCommissioningModeOptions`).

/// Enter (1) or exit (0).
pub const ACTION: u8 = 0x01;
/// Involve a GP commissioning tool in pairing.
pub const INVOLVE_GPM_IN_PAIRING: u8 = 0x04;
/// Involve a GP commissioning tool in security.
pub const INVOLVE_GPM_IN_SECURITY: u8 = 0x02;
/// Broadcast GP Proxy Commissioning Mode to the proxies.
pub const INVOLVE_PROXIES: u8 = 0x08;
