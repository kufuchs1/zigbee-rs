//! The closed set of role types.

/// Prevents downstream crates from inventing new roles, keeping the role
/// set (and the invariants the runtime relies on) closed.
pub trait Sealed {}
