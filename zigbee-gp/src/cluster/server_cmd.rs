//! Commands received by the GP server (sent by proxies, client → server).

/// GP Notification.
pub const NOTIFICATION: u8 = 0x00;
/// GP Pairing Search.
pub const PAIRING_SEARCH: u8 = 0x01;
/// GP Tunneling Stop.
pub const TUNNELING_STOP: u8 = 0x03;
/// GP Commissioning Notification.
pub const COMMISSIONING_NOTIFICATION: u8 = 0x04;
/// GP Sink Commissioning Mode.
pub const SINK_COMMISSIONING_MODE: u8 = 0x05;
/// GP Translation Table Update.
pub const TRANSLATION_TABLE_UPDATE: u8 = 0x07;
/// GP Translation Table Request.
pub const TRANSLATION_TABLE_REQUEST: u8 = 0x08;
/// GP Pairing Configuration.
pub const PAIRING_CONFIGURATION: u8 = 0x09;
/// GP Sink Table Request.
pub const SINK_TABLE_REQUEST: u8 = 0x0A;
/// GP Proxy Table Response.
pub const PROXY_TABLE_RESPONSE: u8 = 0x0B;
