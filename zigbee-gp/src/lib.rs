//! Zigbee Green Power (GP) building blocks for zigbee-rs.
//!
//! This crate is `no_std`, allocation-free and sans-IO. It contains:
//!
//! * [`types`] – GP identifiers, enumerations and alias derivation;
//! * [`frame`] – GPDF (NWK protocol version 3) parsing and building;
//! * [`security`] – GP CCM* nonce/header construction, level 2/3 protection and
//!   TC-LK key wrapping;
//! * [`cluster`] – Green Power cluster (0x0021) command codecs used between
//!   proxies and sinks over the Zigbee network (GP endpoint 242, profile
//!   0xA1E0);
//! * [`commissioning`] – GPD commissioning-related command payloads
//!   (Commissioning, Commissioning Reply, Channel Request/Configuration);
//! * [`dup`] – the GP duplicate filter;
//! * `proxy` (feature `proxy`) – the Proxy Basic state machine and proxy table;
//! * `sink` and `translation` (feature `sink`) – the GP sink / combo state
//!   machine, Sink Table and GPD → ZCL command translation.
//!
//! The crate never touches a radio, a clock or flash directly. Callers feed
//! received frames and the current monotonic time in milliseconds, and drain
//! the resulting transmissions and persistence requests.
//!
//! Wire formats follow the Green Power specification (docs-14-0563) and are
//! cross-checked against the zigpy sink implementation used by Home Assistant
//! ZHA; see the golden-vector tests in `tests/`.

#![no_std]
#![deny(unsafe_code)]
// The sink's feature modules (`app-description`, `involve-tc`,
// `key-provisioning`) re-export their public items in `sink`, where the
// sink's API stands; the lint on `pub use` sits on the crate, as a lint
// attribute on the `use` itself has no effect.
#![cfg_attr(
    any(feature = "app-description", feature = "involve-tc", feature = "key-provisioning"),
    expect(clippy::pub_use, reason = "the sink's feature modules are re-exported in `sink`")
)]
// Const trait implementations of the standard library, so that const
// functions use `?`, the methods of Option, Result and bool with const
// closures, `From`, `Ord` and slice ranges like the rest of the code: the GPDF
// header builder, the payload reader and writer, the commissioning and
// cluster encoders and the InvolveTC derivation are const functions. `==` on
// the frame kind, the security level, the communication mode and the join kind
// in const functions (`derive_const`). Integer conversions that keep the low
// bits on purpose (`truncate`) or cannot lose bits (`widen`), also in constant
// contexts (`integer_widen_truncate`).
#![feature(
    const_bool,
    const_closures,
    const_cmp,
    const_convert,
    const_index,
    const_option_ops,
    const_result_trait_fn,
    const_trait_impl,
    const_try,
    derive_const,
    integer_widen_truncate
)]

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;

mod codec;

#[cfg(feature = "app-description")]
pub mod app_description;
pub mod cluster;
pub mod commissioning;
#[cfg(feature = "proxy")] pub mod counter;
pub mod dup;
pub mod frame;
#[cfg(feature = "proxy")] pub mod proxy;
pub mod security;
#[cfg(feature = "sink")] pub mod sink;
#[cfg(feature = "sink")] pub mod translation;
pub mod types;

use core::{num::TryFromIntError, result};
use heapless::CapacityError;

/// The Green Power endpoint (GPEP).
pub const GP_ENDPOINT: u8 = 242;
/// The Green Power application profile identifier.
pub const GP_PROFILE_ID: u16 = 0xA1E0;
/// The Green Power cluster identifier.
pub const GP_CLUSTER_ID: u16 = 0x0021;

/// Errors produced by the codecs in this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Security processing failed (bad MIC or invalid key material).
    AuthFailed,
    /// An output buffer was too small.
    BufferFull,
    /// The AES backend reported a failure.
    CipherFailure,
    /// The frame is not a GPDF (e.g. NWK protocol version is not 3).
    NotGpdf,
    /// The input had bytes after the last field (strict parsers only).
    TrailingBytes,
    /// The input ended before a mandatory field.
    Truncated,
    /// A field carried a value that is reserved or not supported.
    Unsupported,
}

impl From<CapacityError> for Error {
    /// A bounded collection had no room left.
    #[inline]
    fn from(CapacityError { .. }: CapacityError) -> Self { Self::BufferFull }
}

impl From<TryFromIntError> for Error {
    /// A count or length did not fit its wire field.
    #[inline]
    fn from(TryFromIntError { .. }: TryFromIntError) -> Self { Self::BufferFull }
}

/// Result type used throughout the crate.
pub type Result<T> = result::Result<T, Error>;
