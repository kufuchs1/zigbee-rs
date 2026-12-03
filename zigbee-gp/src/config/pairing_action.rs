//! GP Pairing Configuration `Actions` field.

/// Action sub-field mask (bits 0-2).
pub const ACTION_MASK: u8 = 0x07;
/// No action (with [`SEND_GP_PAIRING`]: re-send the GP Pairing of the
/// existing entry).
pub const NO_ACTION: u8 = 0b000;
/// Extend the Sink Table entry (create it when missing).
pub const EXTEND: u8 = 0b001;
/// Replace the Sink Table entry.
pub const REPLACE: u8 = 0b010;
/// Remove this sink's pairing of the GPD.
pub const REMOVE_PAIRING: u8 = 0b011;
/// Remove the GPD.
pub const REMOVE_GPD: u8 = 0b100;
/// Application Description (report descriptors of the GPD).
pub const APPLICATION_DESCRIPTION: u8 = 0b101;
/// Bit 3: the sink sends GP Pairing to the proxies.
pub const SEND_GP_PAIRING: u8 = 0x08;
