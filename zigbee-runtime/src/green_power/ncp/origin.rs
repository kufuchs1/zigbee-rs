//! [`GpFrameReport::origin`](super::GpFrameReport::origin).

/// GPDF heard directly.
pub const DIRECT: u8 = 1;
/// GP Notification from a proxy.
pub const NOTIFICATION: u8 = 2;
/// GP Commissioning Notification from a proxy.
pub const COMMISSIONING_NOTIFICATION: u8 = 3;
