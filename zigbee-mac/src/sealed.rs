//! The seals of [`ParentMacDriver`](crate::ParentMacDriver),
//! [`MacRole`](crate::MacRole) and [`TxOffload`](crate::TxOffload).
//!
//! Only backends and roles defined in this crate can name and implement
//! these traits.

/// Seals [`MacRole`](crate::MacRole) to [`EndDevice`](crate::EndDevice) and
/// [`Parent`](crate::Parent).
pub trait Role {}

/// Seals [`ParentMacDriver`](crate::ParentMacDriver) to in-tree backends.
///
/// Only backends defined in this crate can name and implement this trait,
/// so the parent-capability assertion cannot be forged by a downstream
/// crate. See the `ParentMacDriver` docs for why this is an audited
/// assertion rather than a compiler-checked proof.
pub trait SealedParent {}

/// Seals [`TxOffload`](crate::TxOffload) to its three levels.
pub trait Tx {}
