//! ZCL attribute definitions, access control, and a fixed-capacity attribute
//! store.

use crate::{
    AttributeId,
    ZclStatus,
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess},
    data_types::{ZclDataType, ZclValue},
};
use heapless::vec::VecView;

/// Attribute access mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum Access {
    /// Readable and reportable, not writable.
    ReadOnly   = 0,
    /// Writable, not readable.
    WriteOnly  = 1,
    /// Readable, writable and reportable.
    ReadWrite  = 2,
    /// Read-only but can be included in attribute reports.
    Reportable = 3,
}

impl Access {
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
#[non_exhaustive]
pub struct Definition {
    /// Who may read, write and report the attribute.
    pub access:    Access,
    /// The attribute's ZCL data type.
    pub data_type: ZclDataType,
    /// The attribute identifier.
    pub id:        AttributeId,
    /// The attribute's name in the ZCL specification.
    pub name:      &'static str,
}

impl Definition {
    /// The definition of attribute `id`, named `name`, of type `data_type`
    /// with access mode `access`.
    #[inline]
    #[must_use = "the definition is only built"]
    pub const fn new(id: AttributeId, data_type: ZclDataType, access: Access, name: &'static str) -> Self {
        Self { access, data_type, id, name }
    }
}

/// An attribute entry holding definition metadata and a current value.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Value {
    /// The attribute's static metadata.
    pub definition: Definition,
    /// The attribute's current value.
    pub value:      ZclValue,
}

/// Fixed-capacity store of attribute values using `heapless::Vec`.
///
/// The const generic `N` determines the maximum number of attributes.
#[derive(Debug, Clone)]
pub struct Store<const N: usize> {
    /// The registered attributes, in registration order.
    attrs: heapless::Vec<Value, N>,
}

impl<const N: usize> Default for Store<N> {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl<const N: usize> Store<N> {
    /// The registered attribute `id`.
    fn entry(&self, id: AttributeId) -> Option<&Value> { self.attrs.iter().find(|attr| attr.definition.id == id) }

    /// The registered attribute `id`, for a write.
    fn entry_mut(&mut self, id: AttributeId) -> Option<&mut Value> {
        self.attrs.iter_mut().find(|attr| attr.definition.id == id)
    }

    /// A store holding `attrs`, in this order.
    ///
    /// A cluster builds its store from its attribute table with this: a table
    /// longer than the capacity `N` does not compile, where
    /// [`Self::register`] would fail at run time.
    #[inline]
    #[must_use = "the store is only built"]
    pub const fn from_array<const M: usize>(attrs: [Value; M]) -> Self {
        Self { attrs: heapless::Vec::from_array(attrs) }
    }

    /// Iterate over all stored attribute values.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &Value> { self.attrs.iter() }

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
    pub fn register(&mut self, def: Definition, initial: ZclValue) -> Result<(), ZclStatus> {
        push_attr(self.attrs.as_mut_view(), Value { definition: def, value: initial })
    }

    /// Set attribute `id` to `value`, bypassing access control like
    /// [`AttributeStoreMutAccess::set_raw`], for a cluster that updates one of
    /// its own attributes: an `id` that is not registered is left out, as the
    /// cluster registered every attribute it updates.
    #[inline]
    pub fn update(&mut self, id: AttributeId, value: ZclValue) {
        if let Some(entry) = self.entry_mut(id) {
            entry.value = value;
        }
    }
}

impl<const N: usize> AttributeStoreAccess for Store<N> {
    #[inline]
    fn all_ids(&self) -> heapless::Vec<AttributeId, 32> {
        // Discovery lists at most 32 attributes; a larger store is cut short.
        self.attrs.iter().map(|attr| attr.definition.id).take(32).collect()
    }

    #[inline]
    fn find(&self, id: AttributeId) -> Option<&Definition> { self.entry(id).map(|attr| &attr.definition) }

    #[inline]
    fn get(&self, id: AttributeId) -> Option<&ZclValue> { self.entry(id).map(|attr| &attr.value) }

    #[inline]
    fn is_empty(&self) -> bool { self.attrs.is_empty() }

    #[inline]
    fn len(&self) -> usize { self.attrs.len() }
}

impl<const N: usize> AttributeStoreMutAccess for Store<N> {
    #[inline]
    fn find(&self, id: AttributeId) -> Option<&Definition> { self.entry(id).map(|attr| &attr.definition) }

    /// Write a value to an attribute, respecting access control and type.
    ///
    /// `set` and [`Self::validate_set`] share the capacity-independent check,
    /// so a preflight validation can never disagree with the write it guards —
    /// the guarantee Write Attributes Undivided relies on for atomicity.
    #[inline]
    fn set(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> {
        let slot = self.entry_mut(id).ok_or(ZclStatus::UnsupportedAttribute)?;
        check_writable(&slot.definition, &value)?;
        slot.value = value;
        Ok(())
    }

    /// Unconditionally set a value (for internal / server-side updates that
    /// bypass access control, e.g. updating a `MeasuredValue` sensor reading).
    #[inline]
    fn set_raw(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> {
        let entry = self.entry_mut(id).ok_or(ZclStatus::UnsupportedAttribute)?;
        entry.value = value;
        Ok(())
    }

    /// The exact error [`Self::set`] would return, through the same check.
    #[inline]
    fn validate_set(&self, id: AttributeId, value: &ZclValue) -> Result<(), ZclStatus> {
        let definition = &self.entry(id).ok_or(ZclStatus::UnsupportedAttribute)?.definition;
        check_writable(definition, value)
    }
}

/// Fail with the exact [`ZclStatus`] that [`AttributeStoreMutAccess::set`]
/// produces when the registered attribute `definition` does not accept a write
/// of `value`: `ReadOnly` or `InvalidDataType` (a missing attribute is
/// `UnsupportedAttribute`).
///
/// Free function over the definition (not the capacity-generic store), so
/// this check — shared by both `set` and `validate_set` — is compiled
/// exactly once instead of once per `Store<N>`. Keeping preflight and
/// write funnelled through the same check is what lets Write Attributes
/// Undivided guarantee its all-or-nothing contract.
#[inline(never)]
const fn check_writable(def: &Definition, value: &ZclValue) -> Result<(), ZclStatus> {
    if !def.access.is_writable() {
        return Err(ZclStatus::ReadOnly);
    }
    if value.data_type() != def.data_type {
        return Err(ZclStatus::InvalidDataType);
    }
    Ok(())
}

/// Capacity-independent push: `register` delegates here so it is compiled
/// once instead of once per `Store<N>`.
#[inline(never)]
fn push_attr(attrs: &mut VecView<Value>, entry: Value) -> Result<(), ZclStatus> {
    attrs.push(entry).map_err(|_rejected| ZclStatus::InsufficientSpace)
}
