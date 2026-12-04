//! Alias sequence-number offsets, subtracted (mod 256) from the triggering
//! GPDF MAC sequence number. The result is used both as the alias NWK
//! sequence number and as the APS counter.
//!
//! Source: GP Basic 1.1.2 (CSA 14-0563-19) A.3.6.3.3.2. GP 1.0a (095499r26)
//! had 13 for the commissioned groupcast GP Notification; 1.1 changed it to
//! 9, which `EmberZNet` (`EMBER_GP_NOTIFICATION_COMMISSIONED_GROUPCAST_
//! SEQUENCE_NUMBER_OFFSET`) also uses.

/// Derived groupcast GP Notification.
pub const DERIVED_GROUPCAST: u8 = 0;
/// GP Pairing Search.
pub const PAIRING_SEARCH: u8 = 10;
/// GP Tunneling Stop.
pub const TUNNELING_STOP: u8 = 11;
/// GP Commissioning Notification.
pub const COMMISSIONING_NOTIFICATION: u8 = 12;
/// Commissioned groupcast GP Notification.
pub const COMMISSIONED_GROUPCAST: u8 = 9;
/// Broadcast GP Notification.
pub const BROADCAST_NOTIFICATION: u8 = 14;

/// Alias sequence number for `offset` given the GPDF MAC sequence.
#[inline]
#[must_use = "the sequence number is only computed"]
pub const fn derive(mac_seq: u8, offset: u8) -> u8 { mac_seq.wrapping_sub(offset) }
