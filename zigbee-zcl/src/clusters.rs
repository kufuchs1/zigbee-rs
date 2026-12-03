//! Standard ZCL cluster implementations.
//!
//! Each sub-module implements one cluster, exposing attribute constants,
//! command IDs, and a struct that implements the [`Cluster`] trait.

pub mod alarms;
#[cfg(feature = "float32")] pub mod analog_input;
#[cfg(feature = "float32")] pub mod analog_output;
#[cfg(feature = "float32")] pub mod analog_value;
pub mod ballast_config;
pub mod basic;
pub mod binary_input;
pub mod binary_output;
pub mod binary_value;
#[cfg(feature = "float32")]
pub mod carbon_dioxide;
pub mod color_control;
pub mod device_temp_config;
pub mod diagnostics;
pub mod door_lock;
pub mod electrical;
pub mod fan_control;
pub mod flow_measurement;
#[cfg(feature = "green-power")]
pub mod green_power;
/// Pre-GP skeleton (wrong sink attribute IDs, accepts every command), kept
/// only so images built without `green-power` stay byte-identical.
#[cfg(not(feature = "green-power"))]
#[path = "clusters/green_power_legacy.rs"]
pub mod green_power;
pub mod groups;
pub mod humidity;
pub mod ias_ace;
pub mod ias_wd;
pub mod ias_zone;
pub mod identify;
pub mod illuminance;
pub mod illuminance_level;
pub mod level_control;
pub mod metering;
pub mod multistate_input;
pub mod occupancy;
pub mod on_off;
pub mod on_off_switch_config;
pub mod ota;
pub mod ota_image;
#[cfg(feature = "float32")] pub mod pm25;
pub mod poll_control;
pub mod power_config;
pub mod pressure;
pub mod scenes;
pub mod soil_moisture;
pub mod temperature;
pub mod thermostat;
pub mod thermostat_ui;
pub mod time;
pub mod touchlink;
pub mod window_covering;

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
    data_types::{ZclDataType, ZclValue},
};

/// A cluster's part in behaviour that spans more than one cluster or needs
/// context only the endpoint dispatcher has, reachable through a
/// `dyn Cluster`.
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime matches every role without a wildcard arm; the switch belongs to the integration step"
)]
pub enum ClusterRole<'cluster> {
    /// Nothing beyond its own commands and attributes.
    None,
    /// A cluster whose state is stored in and recalled from scenes.
    SceneState(&'cluster mut dyn scenes::SceneCapable),
    /// The endpoint's scene table (ZCL r8 §3.7). Reached only through the
    /// Scenes server's own vtable, so images without a Scenes server do not
    /// link the scene-table command handling.
    SceneTable(&'cluster mut dyn scenes::SceneTable),
}

/// Trait that all cluster implementations must satisfy.
pub trait Cluster {
    /// Immutable access to the cluster's attribute store.
    fn attributes(&self) -> &dyn AttributeStoreAccess;

    /// Mutable access to the cluster's attribute store.
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess;

    /// The cluster identifier for this cluster.
    fn cluster_id(&self) -> ClusterId;

    /// This cluster's [`ClusterRole`]. A cluster implementing
    /// [`scenes::SceneCapable`] returns [`ClusterRole::SceneState`] so its
    /// state is captured by Store Scene and restored by Recall Scene.
    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    /// Command IDs this cluster can generate (server→client).
    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    /// Handle a cluster-specific command.
    ///
    /// Returns the response payload on success.
    ///
    /// # Errors
    ///
    /// The ZCL status of the default response when the command is not
    /// supported, malformed or cannot be carried out.
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus>;

    /// Handle a cluster-specific command received from the node whose IEEE
    /// address is `_src_ieee` (`None` when the dispatcher could not resolve
    /// it). Clusters whose commands are only valid from a particular peer
    /// override this; e.g. an IAS Zone server accepts a Zone Enroll Response
    /// only from its CIE (ZCL r8 §8.2.2.3.1). Dispatchers call this rather
    /// than [`Self::handle_command`].
    ///
    /// # Errors
    ///
    /// As [`Self::handle_command`].
    #[inline]
    fn handle_command_from(
        &mut self,
        _src_ieee: Option<u64>,
        cmd_id: CommandId,
        payload: &[u8],
    ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        self.handle_command(cmd_id, payload)
    }

    /// Command IDs this cluster can receive (client→server).
    #[inline]
    fn received_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    /// Restore this cluster's writable application attributes and transient
    /// command/effect state to their constructor (factory) defaults, as part
    /// of BDB 3.0.1 / ZCL Basic cluster `ResetToFactoryDefaults` handling.
    ///
    /// Implementations MUST NOT:
    /// - touch APS group or binding tables, network/security state, or any
    ///   commissioning/enrollment relationship (e.g. IAS CIE binding) — those
    ///   are reset only by the full BDB factory-reset procedure;
    /// - erase security-sensitive credential stores (e.g. Door Lock PIN codes)
    ///   or durable security frame counters/keys;
    /// - discard cumulative metering/energy registers or other durable
    ///   billing-relevant data;
    /// - clobber read-only identity, physical capability, or calibration
    ///   attributes supplied by the product at construction time (e.g.
    ///   manufacturer/model strings, sensor min/max range, zone/switch type).
    ///
    /// Every in-tree implementation provides an explicit body — including a
    /// deliberate no-op for clusters with no resettable state — so that
    /// adding a new writable attribute or piece of transient command state
    /// forces an explicit decision here rather than a silent default.
    fn reset_to_factory_defaults(&mut self);
}

/// Type-erased read access to an attribute store.
pub trait AttributeStoreAccess {
    /// Return all attribute IDs in the store (for discover attributes).
    #[inline]
    fn all_ids(&self) -> heapless::Vec<AttributeId, 32> {
        heapless::Vec::new() // default empty, overridden by real stores
    }
    /// The definition of attribute `id`, if the store holds it.
    fn find(&self, id: AttributeId) -> Option<&AttributeDefinition>;
    /// The current value of attribute `id`, if the store holds it.
    fn get(&self, id: AttributeId) -> Option<&ZclValue>;
    /// Whether the store holds no attribute.
    fn is_empty(&self) -> bool;
    /// The number of attributes in the store.
    fn len(&self) -> usize;
}

/// Type-erased write access to an attribute store.
pub trait AttributeStoreMutAccess {
    /// Look up an attribute definition for validation (needed by Write
    /// Undivided).
    fn find(&self, id: AttributeId) -> Option<&AttributeDefinition>;
    /// Write `value` into attribute `id`, respecting access control and type.
    ///
    /// # Errors
    ///
    /// `UnsupportedAttribute`, `ReadOnly`, `InvalidDataType` or a status the
    /// store adds (see [`Self::validate_set`]); the store is then unchanged.
    fn set(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus>;
    /// Write `value` into attribute `id`, bypassing access control (for
    /// server-side updates such as a new sensor reading).
    ///
    /// # Errors
    ///
    /// `UnsupportedAttribute` when the store does not hold `id`.
    fn set_raw(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus>;
    /// Report whether a [`Self::set`] of `value` into `id` would succeed,
    /// without mutating the store.
    ///
    /// Write Attributes Undivided relies on this to honour its all-or-nothing
    /// contract: once `validate_set` returns `Ok(())` for every record, the
    /// apply phase's `set` calls must not fail, so no record can partially
    /// commit.
    ///
    /// The default reproduces the documented store contract enforced by
    /// [`AttributeStore::set`]: the attribute must exist
    /// (`UnsupportedAttribute`), be writable (`ReadOnly`), and the supplied
    /// value's data type must match the attribute's declared type
    /// (`InvalidDataType`). A store whose `set` can fail for any additional
    /// reason MUST override this method so it stays exactly consistent with
    /// `set`; otherwise an undivided write it validates may still commit part
    /// of a batch.
    ///
    /// # Errors
    ///
    /// The status [`Self::set`] would fail with.
    #[inline]
    fn validate_set(&self, id: AttributeId, value: &ZclValue) -> Result<(), ZclStatus> {
        let Some(def) = self.find(id) else {
            return Err(ZclStatus::UnsupportedAttribute);
        };
        if !def.access.is_writable() {
            Err(ZclStatus::ReadOnly)
        } else if value.data_type() != def.data_type {
            Err(ZclStatus::InvalidDataType)
        } else {
            Ok(())
        }
    }
}

impl<const N: usize> AttributeStoreAccess for AttributeStore<N> {
    #[inline]
    fn all_ids(&self) -> heapless::Vec<AttributeId, 32> {
        // Discovery lists at most 32 attributes; a larger store is cut short
        // as before.
        self.iter().map(|attr| attr.definition.id).take(32).collect()
    }

    #[inline]
    fn find(&self, id: AttributeId) -> Option<&AttributeDefinition> { self.find(id) }

    #[inline]
    fn get(&self, id: AttributeId) -> Option<&ZclValue> { self.get(id) }

    #[inline]
    fn is_empty(&self) -> bool { self.is_empty() }

    #[inline]
    fn len(&self) -> usize { self.len() }
}

impl<const N: usize> AttributeStoreMutAccess for AttributeStore<N> {
    #[inline]
    fn find(&self, id: AttributeId) -> Option<&AttributeDefinition> { self.find(id) }

    #[inline]
    fn set(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> { self.set(id, value) }

    #[inline]
    fn set_raw(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> { self.set_raw(id, value) }

    #[inline]
    fn validate_set(&self, id: AttributeId, value: &ZclValue) -> Result<(), ZclStatus> {
        // Exact preflight for the in-tree store: delegates to the same
        // `writable_slot` resolver used by `set`, so validation and the write
        // it guards can never diverge.
        self.validate_set(id, value)
    }
}

/// The definition of attribute `id`, called `name`, of type `data_type` with
/// `access`.
pub(crate) const fn definition(
    id: AttributeId,
    data_type: ZclDataType,
    access: AttributeAccess,
    name: &'static str,
) -> AttributeDefinition {
    AttributeDefinition { id, data_type, access, name }
}

/// Register attribute `definition` with its `initial` value in the store of
/// a cluster server.
///
/// A server sizes its store for the attributes it registers, each once, so
/// the registration cannot fail; a debug build checks it.
pub(crate) fn register<const N: usize>(
    store: &mut AttributeStore<N>,
    definition: AttributeDefinition,
    initial: ZclValue,
) {
    let registered = store.register(definition, initial);
    debug_assert!(registered.is_ok(), "a cluster server's store holds every attribute it registers");
}

/// Set attribute `id`, which the cluster server registered itself, to
/// `value`, bypassing access control.
///
/// Setting fails only for an attribute the store does not hold, which a debug
/// build checks.
pub(crate) fn update<const N: usize>(store: &mut AttributeStore<N>, id: AttributeId, value: ZclValue) {
    let updated = store.set_raw(id, value);
    debug_assert!(updated.is_ok(), "a cluster server updates only attributes it registered");
}

/// The wire value of `status`.
#[expect(
    clippy::as_conversions,
    reason = "`ZclStatus` is defined in lib.rs, outside this step, without `From<ZclStatus> for u8`; the conversion \
              belongs to the integration step"
)]
pub(crate) const fn status_byte(status: ZclStatus) -> u8 { status as u8 }

/// A command response payload holding `bytes`.
///
/// # Errors
///
/// `InsufficientSpace` when `bytes` exceed the 64-byte payload.
pub(crate) fn response(bytes: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
    heapless::Vec::from_slice(bytes).or(Err(ZclStatus::InsufficientSpace))
}

/// Append `bytes` to the command response payload `payload`.
///
/// # Errors
///
/// `InsufficientSpace` when the payload would exceed 64 bytes; it is then
/// unchanged.
pub(crate) fn append(payload: &mut heapless::Vec<u8, 64>, bytes: &[u8]) -> Result<(), ZclStatus> {
    payload.extend_from_slice(bytes).or(Err(ZclStatus::InsufficientSpace))
}
