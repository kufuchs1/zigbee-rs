//! The lifecycle suite of the routing, coordinator and Trust Center
//! frontends (feature `router`): every module is test-only.

// Deliberate truncations of counters to their 8-bit wire fields
// (`truncate`) and lossless widenings (`widen`) without `as`.
#![feature(integer_widen_truncate)]
// Poisoning the storage of the in-place constructor without `unsafe`
// (`MaybeUninit::as_bytes_mut`).
#![cfg_attr(feature = "trust-center", feature(maybe_uninit_as_bytes))]

extern crate alloc;

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;

#[cfg(test)] mod tests;
