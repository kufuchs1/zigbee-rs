//! ZCL status codes returned by [`Sink::on_server_command`] and
//! [`Sink::write_attribute`].
//!
//! [`Sink::on_server_command`]: super::Sink::on_server_command
//! [`Sink::write_attribute`]: super::Sink::write_attribute

/// `INVALID_DATA_TYPE`.
pub const INVALID_DATA_TYPE: u8 = 0x8D;
/// `INVALID_FIELD`.
pub const INVALID_FIELD: u8 = 0x85;
/// `INVALID_VALUE`.
pub const INVALID_VALUE: u8 = 0x87;
/// `NOT_FOUND`.
pub const NOT_FOUND: u8 = 0x8B;
/// `READ_ONLY`.
pub const READ_ONLY: u8 = 0x88;
/// `SUCCESS`.
pub const SUCCESS: u8 = 0x00;
/// `UNSUPPORTED_ATTRIBUTE`.
pub const UNSUPPORTED_ATTRIBUTE: u8 = 0x86;
/// `UNSUP_CLUSTER_COMMAND`.
pub const UNSUP_COMMAND: u8 = 0x81;
