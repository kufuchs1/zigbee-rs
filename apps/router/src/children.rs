//! Compile-time child-table capabilities.

/// Non-parent frontends have no child-table storage or lifecycle.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "composition roots and the lifecycle tests pass the unit value `NoChildren`"
)]
pub struct NoChildren;

/// Concrete child-table storage owned by a parent router or coordinator.
#[derive(Debug)]
pub struct PersistentChildren<C> {
    /// The product's child-table store.
    store: C,
}

impl<C> PersistentChildren<C> {
    /// Hands the store back.
    #[inline]
    pub fn into_inner(self) -> C { self.store }

    /// Wraps the product's child-table store.
    #[inline]
    pub const fn new(store: C) -> Self { Self { store } }

    /// The child-table store.
    #[inline]
    pub const fn store(&self) -> &C { &self.store }

    /// The child-table store, mutably.
    #[inline]
    pub const fn store_mut(&mut self) -> &mut C { &mut self.store }
}
