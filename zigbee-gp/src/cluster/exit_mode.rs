//! Exit-mode bits of GP Proxy Commissioning Mode.

/// Exit on the first GP Pairing received.
pub const ON_FIRST_PAIRING: u8 = 0b01;
/// Exit on an explicit exit command.
pub const ON_EXPLICIT_EXIT: u8 = 0b10;
