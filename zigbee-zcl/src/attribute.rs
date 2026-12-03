//! ZCL attribute definitions, access control, and a fixed-capacity attribute
//! store.

use crate::{
    AttributeId,
    ZclStatus,
    data_types::{ZclDataType, ZclValue},
};
use heapless::vec::VecView;

/// Attribute access mode.
///
/// The discriminants are the declaration order that the Discover Attributes
/// Extended handler indexes its access-control bit table with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `attribute::AttributeAccess`; the rename belongs to the integration \
              step"
)]
pub enum AttributeAccess {
    /// Readable and reportable, not writable.
    ReadOnly   = 0,
    /// Writable, not readable.
    WriteOnly  = 1,
    /// Readable, writable and reportable.
    ReadWrite  = 2,
    /// Read-only but can be included in attribute reports.
    Reportable = 3,
}

impl AttributeAccess {
    /// Whether reads are allowed.
    #[inline]
    #[must_use = "the access mode is only queried"]
    pub const fn is_readable(&self) -> bool { matches!(self, Self::ReadOnly | Self::ReadWrite | Self::Reportable) }

    /// Whether the attribute is reportable.
    #[inline]
    #[must_use = "the access mode is only queried"]
    pub const fn is_reportable(&self) -> bool { matches!(self, Self::Reportable | Self::ReadWrite | Self::ReadOnly) }

    /// Whether writes are allowed.
    #[inline]
    #[must_use = "the access mode is only queried"]
    pub const fn is_writable(&self) -> bool { matches!(self, Self::WriteOnly | Self::ReadWrite) }
}

/// Static metadata about an attribute (constant, lives in flash).
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime and zigbee-tests build definitions with struct literals; the switch to \
              `AttributeDefinition::new` belongs to the integration step"
)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `attribute::AttributeDefinition`; the rename belongs to the \
              integration step"
)]
pub struct AttributeDefinition {
    /// Who may read, write and report the attribute.
    pub access:    AttributeAccess,
    /// The attribute's ZCL data type.
    pub data_type: ZclDataType,
    /// The attribute identifier.
    pub id:        AttributeId,
    /// The attribute's name in the ZCL specification.
    pub name:      &'static str,
}

impl AttributeDefinition {
    /// The definition of attribute `id`, named `name`, of type `data_type`
    /// with access mode `access`.
    #[inline]
    #[must_use = "the definition is only built"]
    pub const fn new(id: AttributeId, data_type: ZclDataType, access: AttributeAccess, name: &'static str) -> Self {
        Self { access, data_type, id, name }
    }
}

/// An attribute entry holding definition metadata and a current value.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`AttributeStore::iter` yields it); the rename belongs to the integration step"
)]
pub struct AttributeValue {
    /// The attribute's static metadata.
    pub definition: AttributeDefinition,
    /// The attribute's current value.
    pub value:      ZclValue,
}

/// Fixed-capacity store of attribute values using `heapless::Vec`.
///
/// The const generic `N` determines the maximum number of attributes.
#[derive(Debug, Clone)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `attribute::AttributeStore`; the rename belongs to the integration \
              step"
)]
pub struct AttributeStore<const N: usize> {
    /// The registered attributes, in registration order.
    attrs: heapless::Vec<AttributeValue, N>,
}

impl<const N: usize> Default for AttributeStore<N> {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl<const N: usize> AttributeStore<N> {
    /// Find the definition for an attribute.
    #[inline]
    #[must_use = "the store is only queried"]
    #[expect(
        clippy::same_name_method,
        reason = "the `AttributeStoreAccess` and `AttributeStoreMutAccess` impls in `clusters` forward to it and other \
                  packages call it without the traits in scope; merging them belongs to the integration step"
    )]
    pub fn find(&self, id: AttributeId) -> Option<&AttributeDefinition> {
        self.attrs.iter().find(|attr| attr.definition.id == id).map(|attr| &attr.definition)
    }

    /// A store holding `attrs`, in this order.
    ///
    /// A cluster builds its store from its attribute table with this: a table
    /// longer than the capacity `N` does not compile, where
    /// [`Self::register`] would fail at run time.
    #[inline]
    #[must_use = "the store is only built"]
    pub const fn from_array<const M: usize>(attrs: [AttributeValue; M]) -> Self {
        Self { attrs: heapless::Vec::from_array(attrs) }
    }

    /// Look up the current value by attribute ID.
    #[inline]
    #[must_use = "the store is only queried"]
    #[expect(
        clippy::same_name_method,
        reason = "the `AttributeStoreAccess` impl in `clusters` forwards to it and other packages call it without the \
                  trait in scope; merging them belongs to the integration step"
    )]
    pub fn get(&self, id: AttributeId) -> Option<&ZclValue> {
        self.attrs.iter().find(|attr| attr.definition.id == id).map(|attr| &attr.value)
    }

    /// Whether the store has no attributes.
    #[inline]
    #[must_use = "the store is only queried"]
    #[expect(
        clippy::same_name_method,
        reason = "the `AttributeStoreAccess` impl in `clusters` forwards to it and other packages call it without the \
                  trait in scope; merging them belongs to the integration step"
    )]
    pub const fn is_empty(&self) -> bool { self.attrs.is_empty() }

    /// Iterate over all stored attribute values.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &AttributeValue> { self.attrs.iter() }

    /// Number of registered attributes.
    #[inline]
    #[must_use = "the store is only queried"]
    #[expect(
        clippy::same_name_method,
        reason = "the `AttributeStoreAccess` impl in `clusters` forwards to it and other packages call it without the \
                  trait in scope; merging them belongs to the integration step"
    )]
    pub const fn len(&self) -> usize { self.attrs.len() }

    /// Create an empty store.
    #[inline]
    #[must_use = "the store is only built"]
    pub const fn new() -> Self { Self { attrs: heapless::Vec::new() } }

    /// Register an attribute with its initial value.
    ///
    /// # Errors
    ///
    /// [`ZclStatus::InsufficientSpace`] when the store already holds `N`
    /// attributes.
    #[inline]
    pub fn register(&mut self, def: AttributeDefinition, initial: ZclValue) -> Result<(), ZclStatus> {
        push_attr(self.attrs.as_mut_view(), AttributeValue { definition: def, value: initial })
    }

    /// Write a value to an attribute, respecting access control and type.
    ///
    /// # Errors
    ///
    /// [`ZclStatus::UnsupportedAttribute`] when `id` is not registered,
    /// [`ZclStatus::ReadOnly`] when it is not writable and
    /// [`ZclStatus::InvalidDataType`] when `value` is not of its type.
    #[inline]
    #[expect(
        clippy::same_name_method,
        reason = "the `AttributeStoreMutAccess` impl in `clusters` forwards to it and other packages call it without \
                  the trait in scope; merging them belongs to the integration step"
    )]
    pub fn set(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> {
        // `set` and `validate_set` share the capacity-independent check so a
        // preflight validation can never disagree with the write it guards —
        // the guarantee Write Attributes Undivided relies on for atomicity.
        let slot =
            self.attrs.iter_mut().find(|attr| attr.definition.id == id).ok_or(ZclStatus::UnsupportedAttribute)?;
        check_writable(&slot.definition, &value)?;
        slot.value = value;
        Ok(())
    }

    /// Unconditionally set a value (for internal / server-side updates that
    /// bypass access control, e.g. updating a `MeasuredValue` sensor reading).
    ///
    /// # Errors
    ///
    /// [`ZclStatus::UnsupportedAttribute`] when `id` is not registered.
    #[inline]
    #[expect(
        clippy::same_name_method,
        reason = "the `AttributeStoreMutAccess` impl in `clusters` forwards to it and other packages call it without \
                  the trait in scope; merging them belongs to the integration step"
    )]
    pub fn set_raw(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> {
        let entry =
            self.attrs.iter_mut().find(|attr| attr.definition.id == id).ok_or(ZclStatus::UnsupportedAttribute)?;
        entry.value = value;
        Ok(())
    }

    /// Set attribute `id` to `value`, bypassing access control like
    /// [`Self::set_raw`], for a cluster that updates one of its own
    /// attributes: an `id` that is not registered is left out, as the cluster
    /// registered every attribute it updates.
    #[inline]
    pub fn update(&mut self, id: AttributeId, value: ZclValue) {
        if let Some(entry) = self.attrs.iter_mut().find(|attr| attr.definition.id == id) {
            entry.value = value;
        }
    }

    /// Report whether [`Self::set`] would succeed for `value` without mutating
    /// the store.
    ///
    /// # Errors
    ///
    /// The identical [`ZclStatus`] error `set` would return
    /// (`UnsupportedAttribute`, `ReadOnly`, or `InvalidDataType`), covering
    /// every way `set` can fail. Undivided writes preflight with this so a
    /// validated batch can be applied without any record failing part-way.
    #[inline]
    #[expect(
        clippy::same_name_method,
        reason = "the `AttributeStoreMutAccess` impl in `clusters` forwards to it and other packages call it without \
                  the trait in scope; merging them belongs to the integration step"
    )]
    pub fn validate_set(&self, id: AttributeId, value: &ZclValue) -> Result<(), ZclStatus> {
        check_writable(self.find(id).ok_or(ZclStatus::UnsupportedAttribute)?, value)
    }
}

/// Fail with the exact [`ZclStatus`] that [`AttributeStore::set`] produces
/// when the registered attribute `definition` does not accept a write of
/// `value`: `ReadOnly` or `InvalidDataType` (a missing attribute is
/// `UnsupportedAttribute`).
///
/// Free function over the definition (not the capacity-generic store), so
/// this check — shared by both `set` and `validate_set` — is compiled
/// exactly once instead of once per `AttributeStore<N>`. Keeping preflight and
/// write funnelled through the same check is what lets Write Attributes
/// Undivided guarantee its all-or-nothing contract.
#[inline(never)]
fn check_writable(def: &AttributeDefinition, value: &ZclValue) -> Result<(), ZclStatus> {
    if !def.access.is_writable() {
        return Err(ZclStatus::ReadOnly);
    }
    if value.data_type() != def.data_type {
        return Err(ZclStatus::InvalidDataType);
    }
    Ok(())
}

/// Capacity-independent push: `register` delegates here so it is compiled
/// once instead of once per `AttributeStore<N>`.
#[inline(never)]
fn push_attr(attrs: &mut VecView<AttributeValue>, entry: AttributeValue) -> Result<(), ZclStatus> {
    attrs.push(entry).map_err(|_rejected| ZclStatus::InsufficientSpace)
}
