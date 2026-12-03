//! Commands received by the GP client (sent by sinks, server → client).

/// GP Notification Response.
pub const NOTIFICATION_RESPONSE: u8 = 0x00;
/// GP Pairing.
pub const PAIRING: u8 = 0x01;
/// GP Proxy Commissioning Mode.
pub const PROXY_COMMISSIONING_MODE: u8 = 0x02;
/// GP Response.
pub const RESPONSE: u8 = 0x06;
/// GP Translation Table Response.
pub const TRANSLATION_TABLE_RESPONSE: u8 = 0x08;
/// GP Sink Table Response.
pub const SINK_TABLE_RESPONSE: u8 = 0x0A;
/// GP Proxy Table Request.
pub const PROXY_TABLE_REQUEST: u8 = 0x0B;
