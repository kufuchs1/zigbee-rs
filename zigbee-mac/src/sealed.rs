//! The seal of [`ParentMacDriver`](crate::ParentMacDriver).

/// Seals [`ParentMacDriver`](crate::ParentMacDriver) to in-tree backends.
///
/// Only backends defined in this crate can name and implement this trait,
/// so the parent-capability assertion cannot be forged by a downstream
/// crate. See the `ParentMacDriver` docs for why this is an audited
/// assertion rather than a compiler-checked proof.
pub trait SealedParent {}
