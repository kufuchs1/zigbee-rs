//! GP Pairing Configuration `ApplicationInformation` bits.

/// Manufacturer ID present.
pub const MANUFACTURER_ID: u8 = 0x01;
/// Model ID present.
pub const MODEL_ID: u8 = 0x02;
/// GPD command list present.
pub const GPD_COMMANDS: u8 = 0x04;
/// Cluster list present.
pub const CLUSTER_LIST: u8 = 0x08;
/// Switch information present.
pub const SWITCH_INFORMATION: u8 = 0x10;
/// Application description (report descriptors) present / follows.
pub const APPLICATION_DESCRIPTION: u8 = 0x20;
