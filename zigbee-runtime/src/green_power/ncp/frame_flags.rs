//! [`GpFrameReport::flags`](super::GpFrameReport::flags).

/// The GPD opened a receive window after the frame.
pub const RX_AFTER_TX: u8 = 0x01;
/// The payload was encrypted on air and is reported decrypted.
pub const DECRYPTED: u8 = 0x02;
/// The Commissioning payload carries a TC-LK wrapped key.
pub const KEY_WRAPPED: u8 = 0x04;
