//! Top-level re-export / convenience module for ZCL attribute reporting.
//!
//! The actual reporting engine lives in [`crate::foundation::reporting`].
#![expect(clippy::pub_use, reason = "the module is the reporting engine's short path, `zigbee_zcl::reporting`")]

pub use crate::foundation::reporting::*;
