//! Shared router/coordinator lifecycle and compile-time public frontends.

#[cfg(feature = "router")]
use crate::children::PersistentChildren;
use crate::{
    capabilities::{NodeArchetype, RouterStatus, StatusSink, Supervisor},
    children::NoChildren,
    diagnostics::{DiagnosticEvent, Diagnostics, summarize_stack_event},
    error::RouterAppError,
    observer::{NoObserver, RouterObserver},
    parts::RouterParts,
    policy::RouterPolicy,
};
#[cfg(feature = "trust-center")]
use core::mem::MaybeUninit;
use core::{
    future::{Future, ready},
    marker::PhantomData,
    mem,
};
use zigbee_aps::apsme;
#[cfg(feature = "trust-center")]
use zigbee_aps::apsme::ApsUpdateDeviceStatus;
#[cfg(feature = "router")]
use zigbee_mac::ParentMacDriver;
use zigbee_mac::{MacDriver, MacError};
use zigbee_nwk::DeviceType;
#[cfg(feature = "trust-center")]
use zigbee_runtime::ZigbeeDevice;
#[cfg(feature = "router")]
use zigbee_runtime::child_store::ChildTableStore;
#[cfg(feature = "green-power")]
use zigbee_runtime::gp_store::{self, GpProxyStore, PersistentGpProxyTable};
#[cfg(feature = "router")]
use zigbee_runtime::role::{RelayRouter, Router};
#[cfg(feature = "trust-center")]
use zigbee_runtime::security_store::{self, DeniedDevice, DenyKind};
#[cfg(feature = "trust-center")]
use zigbee_runtime::trust_center_runtime::{self, NetworkKeyUpdateMethod, TrustCenterRuntime};
#[cfg(feature = "trust-center")]
use zigbee_runtime::trust_center_store::TrustCenterDeviceStore;
use zigbee_runtime::{
    aps_table_store::{self, ApsTableStore},
    child_store::{
        self,
        ChildDepartureOutcome,
        ChildLeaveCascadeOutcome,
        ChildReassignmentOutcome,
        ChildRemovalOutcome,
    },
    event_loop::{StackEvent, StartError, TickResult},
    node,
    profile,
    role::{self, EndDevice},
    security_store::{ReplayCounterTombstone, SecurityStateStore},
};

/// The runtime node every frontend drives, borrowed for `'node`.
type RouterNode<'node, M, S, P, R> = node::Node<'node, M, S, P, R>;

/// Compile-time absence of durable APS binding/group storage.
#[derive(Debug, Default, Clone, Copy)]
#[expect(clippy::exhaustive_structs, reason = "the lifecycle tests pass the unit value `NoApsTables`")]
pub struct NoApsTables;

/// Product-owned durable APS binding/group store.
pub struct PersistentApsTables<A> {
    /// The product's APS binding/group store.
    store: A,
}

impl<A> PersistentApsTables<A> {
    #[inline]
    pub fn into_inner(self) -> A { self.store }

    #[inline]
    pub const fn new(store: A) -> Self { Self { store } }

    #[inline]
    pub const fn store(&self) -> &A { &self.store }

    #[inline]
    pub const fn store_mut(&mut self) -> &mut A { &mut self.store }
}

/// Application events produced during one finite application step.
///
/// At most one event can come from the bounded receive path and at most one
/// from the subsequent runtime tick. Both are returned by value so a plug or
/// light composition root can synchronize fitted hardware from the profile
/// state after the stack has applied the command.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct StepEvents {
    /// The event of the frame received in the bounded receive window.
    pub incoming: Option<StackEvent>,
    /// The event of the runtime tick.
    pub tick:     Option<StackEvent>,
}

impl StepEvents {
    /// Whether the step produced no event.
    #[inline]
    #[must_use = "the events are only inspected"]
    pub const fn is_empty(&self) -> bool { self.incoming.is_none() && self.tick.is_none() }

    /// The received event, then the tick's.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &StackEvent> { self.incoming.iter().chain(self.tick.iter()) }
}

/// The compile-time identity of one public frontend.
trait Archetype<R: role::Device> {
    /// The NWK device type the frontend's node must have.
    const DEVICE_TYPE: DeviceType;
    /// The archetype reported in status and diagnostics.
    const ID: NodeArchetype;
}

/// Statically selected startup path for one public frontend.
///
/// This is deliberately narrower than a platform or lifecycle trait: it
/// chooses only the first network transition. The shared steady-state loop
/// remains in [`RouterCore`], while each concrete archetype returns the exact
/// runtime future it is allowed to use.
trait StartupPath<R: role::Device>: Archetype<R> {
    /// The first network transition: resume, steer or form.
    fn start<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, R>,
    ) -> impl Future<Output = Result<u16, StartError>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application;
}

/// Statically selected pending-action tick path for one public frontend.
trait TickPath<R: role::Device>: Archetype<R> {
    /// The runtime tick of the frontend's role.
    fn tick<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, R>,
        elapsed_secs: u16,
    ) -> impl Future<Output = Result<TickResult, node::Error>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application;
}

/// The archetype of [`AlwaysOnEndDeviceApp`].
struct AlwaysOnEndDeviceArchetype;
/// The archetype of [`RelayRouterApp`].
#[cfg(feature = "router")]
struct RelayArchetype;
/// The archetype of [`ParentRouterApp`].
#[cfg(feature = "router")]
struct ParentArchetype;
/// The archetype of [`DistributedRouterApp`].
#[cfg(feature = "router")]
struct DistributedArchetype;
/// The archetype of [`CoordinatorApp`] (and of [`TrustCenterCoordinatorApp`]).
#[cfg(feature = "router")]
struct CoordinatorArchetype;

impl Archetype<EndDevice> for AlwaysOnEndDeviceArchetype {
    const DEVICE_TYPE: DeviceType = DeviceType::EndDevice;
    const ID: NodeArchetype = NodeArchetype::AlwaysOnEndDevice;
}

#[cfg(feature = "router")]
impl Archetype<RelayRouter> for RelayArchetype {
    const DEVICE_TYPE: DeviceType = DeviceType::Router;
    const ID: NodeArchetype = NodeArchetype::RelayRouter;
}

#[cfg(feature = "router")]
impl Archetype<Router> for ParentArchetype {
    const DEVICE_TYPE: DeviceType = DeviceType::Router;
    const ID: NodeArchetype = NodeArchetype::ParentRouter;
}

#[cfg(feature = "router")]
impl Archetype<Router> for DistributedArchetype {
    const DEVICE_TYPE: DeviceType = DeviceType::Router;
    const ID: NodeArchetype = NodeArchetype::DistributedRouter;
}

#[cfg(feature = "router")]
impl Archetype<Router> for CoordinatorArchetype {
    const DEVICE_TYPE: DeviceType = DeviceType::Coordinator;
    const ID: NodeArchetype = NodeArchetype::Coordinator;
}

impl StartupPath<EndDevice> for AlwaysOnEndDeviceArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn start<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, EndDevice>,
    ) -> impl Future<Output = Result<u16, StartError>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.start_or_resume_steering()
    }
}

#[cfg(feature = "router")]
impl StartupPath<Router> for DistributedArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn start<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, Router>,
    ) -> impl Future<Output = Result<u16, StartError>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.start_or_resume_distributed_network()
    }
}

#[cfg(feature = "router")]
impl StartupPath<RelayRouter> for RelayArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn start<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> impl Future<Output = Result<u16, StartError>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.start_or_resume_steering()
    }
}

#[cfg(feature = "router")]
impl StartupPath<Router> for ParentArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn start<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, Router>,
    ) -> impl Future<Output = Result<u16, StartError>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.start_or_resume_steering()
    }
}

#[cfg(feature = "router")]
impl StartupPath<Router> for CoordinatorArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn start<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, Router>,
    ) -> impl Future<Output = Result<u16, StartError>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.start_or_resume_coordinator()
    }
}

impl TickPath<EndDevice> for AlwaysOnEndDeviceArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn tick<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, EndDevice>,
        elapsed_secs: u16,
    ) -> impl Future<Output = Result<TickResult, node::Error>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.tick_steering_deferred_reset(elapsed_secs)
    }
}

#[cfg(feature = "router")]
impl TickPath<RelayRouter> for RelayArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn tick<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, RelayRouter>,
        elapsed_secs: u16,
    ) -> impl Future<Output = Result<TickResult, node::Error>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.tick_steering_deferred_reset(elapsed_secs)
    }
}

#[cfg(feature = "router")]
impl TickPath<Router> for ParentArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn tick<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, Router>,
        elapsed_secs: u16,
    ) -> impl Future<Output = Result<TickResult, node::Error>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.tick_steering_deferred_reset(elapsed_secs)
    }
}

#[cfg(feature = "router")]
impl TickPath<Router> for DistributedArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn tick<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, Router>,
        elapsed_secs: u16,
    ) -> impl Future<Output = Result<TickResult, node::Error>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.tick_distributed_deferred_reset(elapsed_secs)
    }
}

#[cfg(feature = "router")]
impl TickPath<Router> for CoordinatorArchetype {
    #[expect(
        clippy::future_not_send,
        reason = "the future borrows the node, whose layers own the MAC driver `M`; `MacDriver` does not require \
                  `Send`, as the stack runs on a single executor"
    )]
    fn tick<'node, M, S, P>(
        node: &'node mut RouterNode<'_, M, S, P, Router>,
        elapsed_secs: u16,
    ) -> impl Future<Output = Result<TickResult, node::Error>> + 'node
    where
        M: MacDriver,
        S: SecurityStateStore,
        P: profile::Application,
    {
        node.tick_coordinator_deferred_reset(elapsed_secs)
    }
}

/// The outcome of restoring the durable child table.
enum ChildRestore {
    /// The stored table was unusable and has been cleared.
    #[cfg(feature = "router")]
    Discarded(child_store::Error),
    /// The frontend keeps no child table.
    NotApplicable,
    /// This many children were restored.
    #[cfg(feature = "router")]
    Restored(usize),
}

/// The outcome of restoring the durable APS binding/group tables.
#[doc(hidden)]
#[non_exhaustive]
pub enum ApsRestore {
    /// The stored tables were unusable and have been cleared.
    Discarded(aps_table_store::Error),
    /// The frontend keeps no durable APS tables.
    NotApplicable,
    /// This many entries were restored.
    Restored(usize),
}

#[doc(hidden)]
pub trait ApsTableLifecycle<M, S, P, R>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    R: role::Device,
{
    /// Whether application link keys and bindings are persisted, so the
    /// runtime may install them.
    const DURABLE_APPLICATION_KEYS: bool;

    /// Clear the live and durable tables; whether anything was cleared.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    fn clear(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, aps_table_store::Error>;

    /// Before fresh steering or formation, clear stored tables that cannot
    /// belong to the next network; whether they were cleared.
    ///
    /// # Errors
    ///
    /// Returns the store's error other than a corrupt or foreign record.
    fn clear_stale_before_fresh(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, R>,
    ) -> Result<bool, aps_table_store::Error>;

    /// Save the tables if they changed; whether they were saved.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    fn persist_if_dirty(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, aps_table_store::Error>;

    /// Restore the durable tables into the runtime, clearing unusable ones.
    ///
    /// # Errors
    ///
    /// Returns the store's error other than a corrupt or foreign record.
    fn restore(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<ApsRestore, aps_table_store::Error>;
}

impl<M, S, P, R> ApsTableLifecycle<M, S, P, R> for NoApsTables
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    R: role::Device,
{
    const DURABLE_APPLICATION_KEYS: bool = false;

    #[inline]
    fn clear(&mut self, _node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, aps_table_store::Error> { Ok(false) }

    #[inline]
    fn clear_stale_before_fresh(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, R>,
    ) -> Result<bool, aps_table_store::Error> {
        Ok(false)
    }

    #[inline]
    fn persist_if_dirty(&mut self, _node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, aps_table_store::Error> {
        Ok(false)
    }

    #[inline]
    fn restore(&mut self, _node: &mut RouterNode<'_, M, S, P, R>) -> Result<ApsRestore, aps_table_store::Error> {
        Ok(ApsRestore::NotApplicable)
    }
}

impl<M, S, P, R, A> ApsTableLifecycle<M, S, P, R> for PersistentApsTables<A>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    R: role::Device,
    A: ApsTableStore,
{
    const DURABLE_APPLICATION_KEYS: bool = true;

    #[inline]
    fn clear(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, aps_table_store::Error> {
        node.device_mut().clear_persisted_aps_tables(&mut self.store)?;
        Ok(true)
    }

    #[inline]
    fn clear_stale_before_fresh(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, R>,
    ) -> Result<bool, aps_table_store::Error> {
        let should_clear = match self.store.stored_is_nonempty() {
            Ok(nonempty) => nonempty,
            Err(aps_table_store::Error::Corrupt | aps_table_store::Error::ForeignNetwork) => true,
            Err(error) => return Err(error),
        };
        if !should_clear {
            return Ok(false);
        }
        node.device_mut().clear_persisted_aps_tables(&mut self.store)?;
        Ok(true)
    }

    #[inline]
    fn persist_if_dirty(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, aps_table_store::Error> {
        node.device_mut().save_aps_tables_if_dirty(&mut self.store)
    }

    #[inline]
    fn restore(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<ApsRestore, aps_table_store::Error> {
        match node.device_mut().restore_aps_tables(&mut self.store) {
            Ok(count) => Ok(ApsRestore::Restored(count)),
            Err(error @ (aps_table_store::Error::Corrupt | aps_table_store::Error::ForeignNetwork)) => {
                node.device_mut().clear_persisted_aps_tables(&mut self.store)?;
                Ok(ApsRestore::Discarded(error))
            },
            Err(error) => Err(error),
        }
    }
}

/// The child-table lifecycle of one frontend: none, or the durable table of
/// a parent.
trait ChildLifecycle<M, S, P, R>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    R: role::Device,
{
    /// Clear the live and durable child table; whether anything was cleared.
    fn clear(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, child_store::Error>;

    /// Before fresh steering or formation, clear a stored child table that
    /// cannot belong to the next network; whether it was cleared.
    fn clear_stale_before_fresh(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, child_store::Error>;

    /// Complete the departure of a child the Trust Center saw leave locally;
    /// whether a departure was completed.
    #[cfg(feature = "trust-center")]
    fn complete_local_departure(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, R>,
        child_address: [u8; 8],
    ) -> Result<bool, child_store::Error>;

    /// The children whose replay domains a pending removal or departure
    /// retires.
    fn pending_replay_tombstones(
        &mut self,
        node: &RouterNode<'_, M, S, P, R>,
    ) -> Result<[Option<[u8; 8]>; 2], child_store::Error>;

    /// Save the child table if it changed; whether it was saved.
    fn persist_if_dirty(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, child_store::Error>;

    /// Restore the durable child table into the runtime.
    fn restore(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<ChildRestore, child_store::Error>;

    /// Advance a staged child departure.
    fn service_pending_departure(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, R>,
    ) -> impl Future<Output = Result<ChildDepartureOutcome, child_store::Error>>;

    /// Advance a staged leave cascade (the children told to leave before this
    /// router leaves).
    fn service_pending_leave_cascade(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, R>,
    ) -> impl Future<Output = Result<ChildLeaveCascadeOutcome, child_store::Error>>;

    /// Advance a staged child reassignment.
    fn service_pending_reassignment(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, R>,
    ) -> impl Future<Output = Result<ChildReassignmentOutcome, child_store::Error>>;

    /// Advance a staged child removal.
    fn service_pending_removal(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, R>,
    ) -> impl Future<Output = Result<ChildRemovalOutcome, child_store::Error>>;

    /// Durably stage a child departure the runtime requested; whether one was
    /// staged.
    fn stage_departure(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, child_store::Error>;

    /// Durably stage a leave cascade the runtime requested; whether one was
    /// staged.
    fn stage_leave_cascade(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, child_store::Error>;

    /// Durably stage a child reassignment the runtime requested; whether one
    /// was staged.
    fn stage_reassignment(&mut self, node: &mut RouterNode<'_, M, S, P, R>) -> Result<bool, child_store::Error>;

    /// Durably stage the removal of `child_address`; whether it was staged.
    fn stage_removal(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, R>,
        child_address: [u8; 8],
    ) -> Result<bool, child_store::Error>;
}

#[cfg(feature = "router")]
impl<M, S, P> ChildLifecycle<M, S, P, RelayRouter> for NoChildren
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
{
    fn clear(&mut self, _node: &mut RouterNode<'_, M, S, P, RelayRouter>) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn clear_stale_before_fresh(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    #[cfg(feature = "trust-center")]
    fn complete_local_departure(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
        _child_address: [u8; 8],
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn pending_replay_tombstones(
        &mut self,
        _node: &RouterNode<'_, M, S, P, RelayRouter>,
    ) -> Result<[Option<[u8; 8]>; 2], child_store::Error> {
        Ok([None, None])
    }

    fn persist_if_dirty(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn restore(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> Result<ChildRestore, child_store::Error> {
        Ok(ChildRestore::NotApplicable)
    }

    fn service_pending_departure(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> impl Future<Output = Result<ChildDepartureOutcome, child_store::Error>> {
        ready(Ok(ChildDepartureOutcome::None))
    }

    fn service_pending_leave_cascade(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> impl Future<Output = Result<ChildLeaveCascadeOutcome, child_store::Error>> {
        ready(Ok(ChildLeaveCascadeOutcome::None))
    }

    fn service_pending_reassignment(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> impl Future<Output = Result<ChildReassignmentOutcome, child_store::Error>> {
        ready(Ok(ChildReassignmentOutcome::None))
    }

    fn service_pending_removal(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> impl Future<Output = Result<ChildRemovalOutcome, child_store::Error>> {
        ready(Ok(ChildRemovalOutcome::None))
    }

    fn stage_departure(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn stage_leave_cascade(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn stage_reassignment(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn stage_removal(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, RelayRouter>,
        _child_address: [u8; 8],
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }
}

impl<M, S, P> ChildLifecycle<M, S, P, EndDevice> for NoChildren
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
{
    fn clear(&mut self, _node: &mut RouterNode<'_, M, S, P, EndDevice>) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn clear_stale_before_fresh(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, EndDevice>,
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    #[cfg(feature = "trust-center")]
    fn complete_local_departure(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, EndDevice>,
        _child_address: [u8; 8],
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn pending_replay_tombstones(
        &mut self,
        _node: &RouterNode<'_, M, S, P, EndDevice>,
    ) -> Result<[Option<[u8; 8]>; 2], child_store::Error> {
        Ok([None, None])
    }

    fn persist_if_dirty(&mut self, _node: &mut RouterNode<'_, M, S, P, EndDevice>) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn restore(&mut self, _node: &mut RouterNode<'_, M, S, P, EndDevice>) -> Result<ChildRestore, child_store::Error> {
        Ok(ChildRestore::NotApplicable)
    }

    fn service_pending_departure(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, EndDevice>,
    ) -> impl Future<Output = Result<ChildDepartureOutcome, child_store::Error>> {
        ready(Ok(ChildDepartureOutcome::None))
    }

    fn service_pending_leave_cascade(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, EndDevice>,
    ) -> impl Future<Output = Result<ChildLeaveCascadeOutcome, child_store::Error>> {
        ready(Ok(ChildLeaveCascadeOutcome::None))
    }

    fn service_pending_reassignment(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, EndDevice>,
    ) -> impl Future<Output = Result<ChildReassignmentOutcome, child_store::Error>> {
        ready(Ok(ChildReassignmentOutcome::None))
    }

    fn service_pending_removal(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, EndDevice>,
    ) -> impl Future<Output = Result<ChildRemovalOutcome, child_store::Error>> {
        ready(Ok(ChildRemovalOutcome::None))
    }

    fn stage_departure(&mut self, _node: &mut RouterNode<'_, M, S, P, EndDevice>) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn stage_leave_cascade(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, EndDevice>,
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn stage_reassignment(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, EndDevice>,
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }

    fn stage_removal(
        &mut self,
        _node: &mut RouterNode<'_, M, S, P, EndDevice>,
        _child_address: [u8; 8],
    ) -> Result<bool, child_store::Error> {
        Ok(false)
    }
}

#[cfg(feature = "router")]
impl<M, S, P, C> ChildLifecycle<M, S, P, Router> for PersistentChildren<C>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
{
    fn clear(&mut self, node: &mut RouterNode<'_, M, S, P, Router>) -> Result<bool, child_store::Error> {
        node.device_mut().clear_persisted_child_table(self.store_mut())?;
        Ok(true)
    }

    fn clear_stale_before_fresh(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, Router>,
    ) -> Result<bool, child_store::Error> {
        let should_clear = match self.store_mut().load() {
            Ok(None) => false,
            Ok(Some(table)) => !table.is_empty(),
            // A fresh network cannot trust a corrupt child record. Recover by
            // replacing it with the explicit empty snapshot.
            Err(child_store::Error::Corrupt | child_store::Error::ForeignNetwork) => true,
            Err(error) => return Err(error),
        };
        if !should_clear {
            return Ok(false);
        }
        node.device_mut().clear_persisted_child_table(self.store_mut())?;
        Ok(true)
    }

    #[cfg(feature = "trust-center")]
    fn complete_local_departure(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, Router>,
        child_address: [u8; 8],
    ) -> Result<bool, child_store::Error> {
        node.device_mut().complete_local_child_departure(self.store_mut(), &child_address)
    }

    fn pending_replay_tombstones(
        &mut self,
        node: &RouterNode<'_, M, S, P, Router>,
    ) -> Result<[Option<[u8; 8]>; 2], child_store::Error> {
        // Avoid touching flash on the steady-state path; restore/staging keeps
        // these role flags synchronized with the durable transactions.
        if !node.device().child_removal_pending() && !node.device().child_departure_pending() {
            return Ok([None, None]);
        }
        let Some(table) = self.store_mut().load()? else {
            return Ok([None, None]);
        };
        table.validate()?;
        Ok([
            table.pending_removal().map(|child| child.ieee_address),
            table.pending_departure().map(|child| child.ieee_address),
        ])
    }

    fn persist_if_dirty(&mut self, node: &mut RouterNode<'_, M, S, P, Router>) -> Result<bool, child_store::Error> {
        node.device_mut().save_child_table_if_dirty(self.store_mut())
    }

    fn restore(&mut self, node: &mut RouterNode<'_, M, S, P, Router>) -> Result<ChildRestore, child_store::Error> {
        match node.device_mut().restore_child_table(self.store_mut()) {
            Ok(count) => Ok(ChildRestore::Restored(count)),
            Err(error @ (child_store::Error::Corrupt | child_store::Error::ForeignNetwork)) => {
                // A corrupt or foreign snapshot must not remain available for a
                // later restart. Clearing through the runtime also drops any
                // live child state and pending Parent Announce work.
                node.device_mut().clear_persisted_child_table(self.store_mut())?;
                Ok(ChildRestore::Discarded(error))
            },
            Err(error) => Err(error),
        }
    }

    async fn service_pending_departure(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, Router>,
    ) -> Result<ChildDepartureOutcome, child_store::Error> {
        node.device_mut().service_pending_child_departure(self.store_mut()).await
    }

    async fn service_pending_leave_cascade(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, Router>,
    ) -> Result<ChildLeaveCascadeOutcome, child_store::Error> {
        node.device_mut().service_pending_child_leave_cascade(self.store_mut()).await
    }

    async fn service_pending_reassignment(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, Router>,
    ) -> Result<ChildReassignmentOutcome, child_store::Error> {
        node.device_mut().service_pending_child_reassignment(self.store_mut()).await
    }

    async fn service_pending_removal(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, Router>,
    ) -> Result<ChildRemovalOutcome, child_store::Error> {
        node.device_mut().service_pending_child_removal(self.store_mut()).await
    }

    fn stage_departure(&mut self, node: &mut RouterNode<'_, M, S, P, Router>) -> Result<bool, child_store::Error> {
        node.device_mut().stage_pending_child_departure(self.store_mut())
    }

    fn stage_leave_cascade(&mut self, node: &mut RouterNode<'_, M, S, P, Router>) -> Result<bool, child_store::Error> {
        node.device_mut().stage_pending_child_leave_cascade(self.store_mut())
    }

    fn stage_reassignment(&mut self, node: &mut RouterNode<'_, M, S, P, Router>) -> Result<bool, child_store::Error> {
        node.device_mut().stage_pending_child_reassignment(self.store_mut())
    }

    fn stage_removal(
        &mut self,
        node: &mut RouterNode<'_, M, S, P, Router>,
        child_address: [u8; 8],
    ) -> Result<bool, child_store::Error> {
        node.device_mut().stage_child_removal(self.store_mut(), &child_address)
    }
}

/// Whether the step continues after a stack event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventControl {
    /// Continue the step.
    Continue,
    /// Return to the composition root now.
    Stop,
}

/// When the next commissioning attempt may run.
///
/// A concrete deadline is held only while it is pending: once observed due it
/// collapses to [`RetrySchedule::Due`], so a deadline left behind while joined
/// or while a secured rejoin was pending can never alias into the future after
/// the 32-bit microsecond counter wraps (half range is about 35.8 minutes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetrySchedule {
    /// Due at this microsecond deadline.
    At(u32),
    /// Factory-new after an explicit Leave: no automatic network search until
    /// the composition root calls `request_commissioning` (or power-cycles).
    AwaitingRequest,
    /// Due now.
    Due,
}

/// Whether a pending factory reset transmits the NWK Leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResetLeave {
    /// BDB factory reset: leave the network first.
    Announce,
    /// No frame ([`zigbee_bdb::BdbLayer::factory_reset_locally`]): a
    /// host-driven coordinator wipe. A pending reset that announces keeps
    /// announcing.
    Local,
}

/// What follows a committed factory reset.
///
/// Ordered by precedence (the discriminants; the derived order follows them,
/// not the order of declaration): when several reasons are requested before
/// the reset commits, the most conservative one wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AfterReset {
    /// Explicit Leave without rejoin (or Trust Center Remove-Device): stay
    /// factory-new and wait for an explicit commissioning request.
    AwaitRequest = 2,
    /// A failed commissioning attempt left a partial join behind: keep the
    /// exponential backoff instead of restarting immediately.
    Backoff      = 1,
    /// Product-requested or recovery reset: steer again immediately.
    Recommission = 0,
}

/// Progress of a staged leave cascade, as the step sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaveCascadeControl {
    /// The cascade completed; the router now leaves.
    Completed {
        /// Whether the router rejoins after its leave.
        rejoin: bool,
    },
    /// No cascade is staged.
    Inactive,
    /// The cascade is still telling children to leave.
    Progress,
}

/// Durable commits a receive or tick left pending.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct PendingCommits {
    /// A child NWK lifecycle replay record awaits its durable commit.
    child_lifecycle_replay: bool,
    /// An APS security indication awaits its durable commit.
    security_indication:    bool,
}

/// The lifecycle shared by every frontend: commissioning, retries, rejoin,
/// factory reset, the joined service step and its durability barriers.
struct RouterCore<'node, M, S, P, R, C, A, K, St, Sv, D, O>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    R: role::Device,
{
    /// The statically selected frontend.
    _archetype: PhantomData<K>,
    /// The statically selected observer.
    _observer: PhantomData<O>,
    /// What follows the pending factory reset.
    after_reset: AfterReset,
    /// The durable APS binding/group tables, if any.
    aps_tables: A,
    /// The child table, if any.
    children: C,
    /// Fresh commissioning attempts so far (wrapping).
    commissioning_attempts: u32,
    /// Product-owned durable Green Power Proxy Table store.
    #[cfg(feature = "green-power")]
    gp_store: Option<&'node mut dyn GpProxyStore>,
    /// Whether initialization completed.
    initialized: bool,
    /// The identify state last reported as online status; `None` forces the
    /// next report.
    last_identifying: Option<bool>,
    /// The microsecond time up to which runtime ticks were accounted.
    last_tick_us: u32,
    /// A joined network is not usable until every auxiliary restore and replay
    /// barrier succeeds. Also covers a failed activation during later rejoin.
    network_activation_pending: bool,
    /// The runtime node.
    node: RouterNode<'node, M, S, P, R>,
    /// The composition root's status sink, supervisor and diagnostics sink.
    parts: RouterParts<St, Sv, D>,
    /// Durable commits a receive or tick left pending.
    pending_commits: PendingCommits,
    /// A factory reset is pending, and whether it transmits the NWK Leave
    /// (one byte, as the `bool` it replaced: TLSR8258 places the app in a
    /// fixed static slot).
    pending_factory_reset: Option<ResetLeave>,
    /// The receive, retry and give-up bounds.
    policy: &'static RouterPolicy,
    /// When the next commissioning attempt (or secured-rejoin retry) may run.
    retry: RetrySchedule,
    /// The next exponential retry delay.
    retry_delay_ms: u32,
    /// When the runtime asked to be ticked again.
    run_again_deadline_us: Option<u32>,
    /// Consecutive secured-rejoin failures.
    secure_rejoin_failures: u8,
}

impl<'node, M, S, P, R, C, A, K, St, Sv, D, O> RouterCore<'node, M, S, P, R, C, A, K, St, Sv, D, O>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    R: role::Device,
    C: ChildLifecycle<M, S, P, R>,
    A: ApsTableLifecycle<M, S, P, R>,
    K: StartupPath<R> + TickPath<R>,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, R>,
{
    /// Only router and coordinator frontends run the GP proxy; an always-on
    /// end device never needs a Proxy Table store.
    #[cfg(feature = "green-power")]
    const GP_ROLE: bool = !matches!(K::DEVICE_TYPE, DeviceType::EndDevice);

    /// Make a joined network usable: checkpoint security, restore the child,
    /// APS and GP tables, retire core-key replay domains, then report the
    /// network ready.
    fn activate_network(&mut self, short_address: u16) -> Result<(), RouterAppError> {
        // No receive/tick/parent-command path is entered before this returns.
        self.network_activation_pending = true;
        self.checkpoint_security()?;
        self.restore_children()?;
        self.restore_aps_tables()?;
        // After the APS group table: GP restores its GPEP group membership.
        #[cfg(feature = "green-power")]
        self.restore_gp_proxy_table()?;
        self.tombstone_retired_core_key_replay_counters()?;
        self.node.reset_remote_reporting();
        self.retry_delay_ms = self.policy.join_retry_initial_ms;
        // Any older deadline is consumed: a later network loss must not
        // compare against it after the microsecond counter wraps.
        self.retry = RetrySchedule::Due;
        self.secure_rejoin_failures = 0;
        self.run_again_deadline_us = None;
        self.last_tick_us = self.now_us();
        self.last_identifying = None;
        self.parts.diagnostics.record(DiagnosticEvent::NetworkReady {
            archetype: K::ID,
            short_address,
            channel: self.node.device().channel(),
            pan_id: self.node.device().pan_id(),
        });
        self.refresh_online_status();
        O::on_network_ready(self.node.device());
        self.network_activation_pending = false;
        Ok(())
    }

    /// Follow-up for a Leave without rejoin.
    ///
    /// A joining node (router, relay, always-on End Device) stays factory-new
    /// and waits for an explicit commissioning request: a coordinator-issued
    /// `Mgmt_Leave/Leave` without rejoin or a Trust Center Remove-Device means
    /// "removed from the network", so it must not search again on its own.
    /// The runtime reports a local `UserAction::Leave`/`FactoryReset` with the
    /// same `Left` event; composition roots that want an immediate fresh
    /// search use [`Self::urgent_factory_reset_and_recommission`] or
    /// [`Self::request_commissioning`]. A forming PAN coordinator is never
    /// removed by a parent, so it re-forms immediately.
    const fn after_leave() -> AfterReset {
        if matches!(K::ID, NodeArchetype::Coordinator) { AfterReset::Recommission } else { AfterReset::AwaitRequest }
    }

    /// Run one commissioning attempt and schedule what follows its outcome.
    async fn attempt_start(&mut self) -> Result<(), RouterAppError> {
        self.commissioning_attempts = self.commissioning_attempts.wrapping_add(1);
        self.set_status(RouterStatus::Commissioning { archetype: K::ID, attempt: self.commissioning_attempts });
        self.parts
            .diagnostics
            .record(DiagnosticEvent::CommissioningAttempt { archetype: K::ID, attempt: self.commissioning_attempts });
        let started_us = self.now_us();
        O::on_commissioning_attempt(self.node.device(), self.commissioning_attempts, started_us);
        let pending_before = self.node.device().secure_rejoin_pending();
        let result = await_in_place!(K::start(&mut self.node));
        O::on_start_result(self.node.device(), result);

        match result {
            Ok(short_address) => self.activate_network(short_address),
            Err(error @ StartError::PersistenceFailed(_)) => {
                self.parts.diagnostics.record(DiagnosticEvent::StartFailed { error });
                Err(RouterAppError::Start(error))
            },
            Err(error) => {
                self.parts.diagnostics.record(DiagnosticEvent::StartFailed { error });
                if pending_before || self.node.device().secure_rejoin_pending() {
                    self.note_secure_rejoin_failure(Some(error))
                } else {
                    if self.node.device().steering_diagnostics().device_annce_exhausted() {
                        // The association, network key and counter
                        // reservation survive a failed announce and must be
                        // discarded before steering again, but the retry
                        // stays on the exponential backoff.
                        self.request_factory_reset(AfterReset::Backoff);
                        return Ok(());
                    }
                    self.schedule_failed_attempt();
                    Ok(())
                }
            },
        }
    }

    /// Stay factory-new until the composition root explicitly requests
    /// commissioning. Used after an explicit Leave without rejoin.
    fn await_commissioning_request(&mut self) {
        self.retry_delay_ms = self.policy.join_retry_initial_ms;
        self.retry = RetrySchedule::AwaitingRequest;
        self.run_again_deadline_us = None;
        self.last_identifying = None;
        self.parts.diagnostics.record(DiagnosticEvent::AwaitingCommissioningRequest);
        self.set_status(RouterStatus::Starting { archetype: K::ID });
    }

    /// Whether the node waits for an explicit commissioning request.
    const fn awaiting_commissioning_request(&self) -> bool { matches!(self.retry, RetrySchedule::AwaitingRequest) }

    /// Checkpoint the security state and record whether it changed.
    fn checkpoint_security(&mut self) -> Result<(), RouterAppError> {
        let changed = self.node.checkpoint_security()?;
        self.parts.diagnostics.record(DiagnosticEvent::SecurityCheckpoint { changed });
        Ok(())
    }

    /// Clear the durable APS (and GP Proxy) tables.
    fn clear_aps_tables(&mut self) -> Result<(), RouterAppError> {
        if self.aps_tables.clear(&mut self.node)? {
            self.parts.diagnostics.record(DiagnosticEvent::ApsTablesCleared);
        }
        #[cfg(feature = "green-power")]
        self.clear_gp_proxy_table()?;
        Ok(())
    }

    /// Clear the durable child table.
    fn clear_children(&mut self) -> Result<(), RouterAppError> {
        if self.children.clear(&mut self.node)? {
            self.parts.diagnostics.record(DiagnosticEvent::ChildTableCleared);
        }
        Ok(())
    }

    /// Clear the live and durable Proxy Table (leave, factory reset, a
    /// failed commissioning, or a host that asks for it). An already empty
    /// table is not rewritten.
    ///
    /// # Errors
    ///
    /// [`RouterAppError::GreenPowerStoreMissing`] without a GP store, and the
    /// store's error when the empty table cannot be stored.
    #[cfg(feature = "green-power")]
    fn clear_gp_proxy_table(&mut self) -> Result<(), RouterAppError> {
        if !Self::GP_ROLE {
            return Ok(());
        }
        let live_empty = self.node.device().gp_proxy().entries().is_empty();
        let Some(store) = self.gp_store.as_deref_mut() else {
            return Err(RouterAppError::GreenPowerStoreMissing);
        };
        if live_empty && !Self::stored_gp_proxy_table_needs_clear(store)? {
            return Ok(());
        }
        self.node.device_mut().clear_persisted_gp_proxy_table(store)?;
        self.parts.diagnostics.record(DiagnosticEvent::GpProxyTableCleared);
        Ok(())
    }

    /// Before fresh steering or formation, clear stored APS (and GP Proxy)
    /// tables that cannot belong to the next network.
    fn clear_stale_aps_tables_before_fresh(&mut self) -> Result<(), RouterAppError> {
        if self.aps_tables.clear_stale_before_fresh(&mut self.node)? {
            self.parts.diagnostics.record(DiagnosticEvent::ApsTablesCleared);
        }
        #[cfg(feature = "green-power")]
        self.clear_stale_gp_proxy_table_before_fresh()?;
        Ok(())
    }

    /// Before fresh steering or formation, clear a stored child table that
    /// cannot belong to the next network.
    fn clear_stale_children_before_fresh(&mut self) -> Result<(), RouterAppError> {
        if self.children.clear_stale_before_fresh(&mut self.node)? {
            self.parts.diagnostics.record(DiagnosticEvent::ChildTableCleared);
        }
        Ok(())
    }

    /// Before fresh steering or formation: drop a stored Proxy Table that
    /// cannot belong to the network about to be joined.
    #[cfg(feature = "green-power")]
    fn clear_stale_gp_proxy_table_before_fresh(&mut self) -> Result<(), RouterAppError> {
        if !Self::GP_ROLE {
            return Ok(());
        }
        let Some(store) = self.gp_store.as_deref_mut() else {
            return Err(RouterAppError::GreenPowerStoreMissing);
        };
        if Self::stored_gp_proxy_table_needs_clear(store)? {
            self.clear_gp_proxy_table()?;
        }
        Ok(())
    }

    /// Commit a pending factory reset and schedule what follows it.
    async fn complete_pending_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        if self.pending_factory_reset.is_none() {
            return Ok(());
        }
        let result = self.reset_network().await;
        O::on_urgent_factory_reset_result(self.node.device(), result);
        result?;
        self.pending_factory_reset = None;
        self.secure_rejoin_failures = 0;
        match mem::replace(&mut self.after_reset, AfterReset::Recommission) {
            AfterReset::Recommission => self.schedule_immediate_recommission(),
            // Keep the doubled delay: a repeatable failure must not turn into
            // a tight reset/steer loop with a journal write per iteration.
            AfterReset::Backoff => self.schedule_failed_attempt(),
            AfterReset::AwaitRequest => self.await_commissioning_request(),
        }
        self.parts.supervisor.heartbeat();
        Ok(())
    }

    /// Finish the durable commits a previous step left pending; with
    /// `DEFER_SECURITY` the Trust Center frontend commits the security
    /// indication itself.
    async fn complete_pending_receive_durability<const DEFER_SECURITY: bool>(&mut self) -> Result<(), RouterAppError> {
        if self.pending_commits.security_indication && !DEFER_SECURITY {
            self.node.complete_security_indication_persistence().await?;
            self.pending_commits.security_indication = false;
        }
        if self.pending_commits.child_lifecycle_replay {
            self.node.complete_child_nwk_lifecycle_persistence().await?;
            self.pending_commits.child_lifecycle_replay = false;
        }
        Ok(())
    }

    /// Whether `deadline` has passed at `now` on the wrapping 32-bit
    /// microsecond clock.
    const fn deadline_due(now: u32, deadline: u32) -> bool { now.wrapping_sub(deadline) < 0x8000_0000 }

    /// Whole seconds since the last tick (at most `u16::MAX`), consumed from
    /// the tick clock.
    fn elapsed_tick_secs(&mut self) -> u16 {
        let whole_secs = self.now_us().wrapping_sub(self.last_tick_us).div_euclid(1_000_000);
        let elapsed_secs = u16::try_from(whole_secs).unwrap_or(u16::MAX);
        // At most `u32::MAX / 1_000_000` seconds: the product never wraps.
        self.last_tick_us = self.last_tick_us.wrapping_add(u32::from(elapsed_secs).wrapping_mul(1_000_000));
        elapsed_secs
    }

    /// Whether a factory reset is pending.
    const fn factory_reset_pending(&self) -> bool { self.pending_factory_reset.is_some() }

    /// Report an unrecoverable error and reset through the supervisor.
    fn fatal(&mut self, error: RouterAppError) -> ! {
        O::on_fault(self.node.device(), error);
        self.parts.diagnostics.record(DiagnosticEvent::Fatal(error));
        self.set_status(RouterStatus::Fault { archetype: K::ID });
        self.parts.supervisor.reset()
    }

    /// React to one stack event.
    async fn handle_stack_event(&mut self, event: &StackEvent) -> Result<EventControl, RouterAppError> {
        O::on_stack_event(self.node.device(), event);
        self.parts.diagnostics.record(DiagnosticEvent::StackEvent(summarize_stack_event(event)));

        match *event {
            StackEvent::Joined { short_address, channel: _, pan_id: _ } => {
                self.activate_network(short_address)?;
                Ok(EventControl::Continue)
            },
            StackEvent::Left | StackEvent::LeaveRequested => {
                self.request_factory_reset(Self::after_leave());
                Ok(EventControl::Stop)
            },
            StackEvent::AttributeReport { src_addr: _, endpoint: _, cluster_id: _, attr_id: _ }
            | StackEvent::CommandReceived {
                src_addr: _,
                source_endpoint: _,
                endpoint: _,
                cluster_id: _,
                frame_type: _,
                command_id: _,
                seq_number: _,
                payload: _,
            }
            | StackEvent::DefaultResponse { src_addr: _, endpoint: _, cluster_id: _, command_id: _, status: _ }
            | StackEvent::ReportingConfigured {
                src_addr: _,
                source_endpoint: _,
                endpoint: _,
                cluster_id: _,
                configured_clusters: _,
            }
            | StackEvent::PermitJoinChanged { open: _ }
            | StackEvent::DeviceAnnounced { address: _, short_address: _, capabilities: _ }
            | StackEvent::ReportSent
            | StackEvent::OtaImageAvailable { version: _, size: _ }
            | StackEvent::OtaProgress { percent: _ }
            | StackEvent::OtaComplete
            | StackEvent::OtaFailed
            | StackEvent::OtaDelayedActivation { delay_secs: _ } => Ok(EventControl::Continue),
            StackEvent::CommissioningComplete { success: true } => {
                self.secure_rejoin_failures = 0;
                self.checkpoint_security()?;
                Ok(EventControl::Continue)
            },
            StackEvent::CommissioningComplete { success: false } => {
                self.checkpoint_security()?;
                if self.node.device().secure_rejoin_pending() {
                    self.note_secure_rejoin_failure(None)?;
                } else {
                    self.clear_children()?;
                    self.clear_aps_tables()?;
                    self.node.reset_remote_reporting();
                    self.schedule_immediate_recommission();
                }
                Ok(EventControl::Stop)
            },
            StackEvent::ApsSecurityIndication(indication) => {
                if let apsme::SecurityIndication::RemoveDevice(removal) = indication {
                    if self.children.stage_removal(&mut self.node, removal.child_address)? {
                        self.parts
                            .diagnostics
                            .record(DiagnosticEvent::ChildRemovalStaged { child_address: removal.child_address });
                    }
                    self.node.tombstone_replay_counters(ReplayCounterTombstone::Device(removal.child_address))?;
                }
                Ok(EventControl::Continue)
            },
            // Local ZCL dispatch already restored writable application
            // attributes. Basic Reset is not Leave/factory-new: network
            // membership, credentials, counter floors, bindings, groups, and
            // parent state remain intact. Return to the composition root
            // immediately so fitted outputs can be synchronized before any
            // subsequent maintenance tick.
            StackEvent::BasicResetToFactoryDefaults => Ok(EventControl::Stop),
            StackEvent::RejoinRequested => {
                self.perform_secure_rejoin().await?;
                // The network relationship changed underneath this service
                // iteration. Never continue into a second tick against it.
                Ok(EventControl::Stop)
            },
        }
    }

    /// React to one runtime tick result; a tick event is returned in `events`.
    async fn handle_tick_result(
        &mut self,
        elapsed_secs: u16,
        result: TickResult,
        events: &mut StepEvents,
    ) -> Result<EventControl, RouterAppError> {
        O::on_tick(self.node.device(), elapsed_secs, &result);
        match result {
            TickResult::Idle => {
                self.run_again_deadline_us = None;
                Ok(EventControl::Continue)
            },
            TickResult::RunAgain(delay_ms) => {
                self.set_run_again(delay_ms)?;
                Ok(EventControl::Continue)
            },
            TickResult::Event(event) => {
                self.run_again_deadline_us = None;
                let control = self.handle_stack_event(&event).await?;
                events.tick = Some(event);
                Ok(control)
            },
        }
    }

    /// Initialize and commit any network reset it requested.
    async fn initialize(&mut self) -> Result<(), RouterAppError> {
        self.initialize_deferred_factory_reset().await?;
        self.complete_pending_factory_reset_and_recommission().await
    }

    /// Initialize: clear the stale tables of an uncommissioned node, configure
    /// default reporting and run the first commissioning attempt. A requested
    /// network reset stays pending.
    async fn initialize_deferred_factory_reset(&mut self) -> Result<(), RouterAppError> {
        if self.initialized {
            return Err(RouterAppError::AlreadyInitialized);
        }
        self.set_status(RouterStatus::Starting { archetype: K::ID });
        self.parts.diagnostics.record(DiagnosticEvent::InitializationStarted { archetype: K::ID });
        let commissioned = self.node.load_security_state()?.is_some_and(|state| state.commissioned);
        if !commissioned {
            // Without a commissioned security record there is no current
            // parent membership to which a stored child table can belong.
            // Clear before fresh steering/formation, including the
            // same-extended-PAN-ID case that EPID binding cannot distinguish.
            self.clear_stale_children_before_fresh()?;
            self.clear_stale_aps_tables_before_fresh()?;
        }
        self.node.configure_default_reporting().map_err(|error| RouterAppError::Node(error.into()))?;
        self.parts.diagnostics.record(DiagnosticEvent::DefaultReportingConfigured);
        self.attempt_start().await?;
        self.initialized = true;
        Ok(())
    }

    /// The joined step's receive window, cut short for the next due GP
    /// Notification (the tunnelling delay is 15-100 ms).
    #[cfg(feature = "green-power")]
    fn joined_wait_us(&mut self) -> u32 {
        let wait_us = self.next_wait_us(false);
        self.node.device_mut().gp_next_wait_us().map_or(wait_us, |gp_wait_us| wait_us.min(gp_wait_us))
    }

    /// The joined step's receive window.
    #[cfg(not(feature = "green-power"))]
    fn joined_wait_us(&self) -> u32 { self.next_wait_us(false) }

    /// The longest wait the receive slice and the watchdog allow.
    fn max_wait_us(&self) -> u32 {
        let watchdog_limit = self
            .parts
            .supervisor
            .max_wait_ms()
            .map_or(self.policy.max_receive_slice_us, |duration_ms| duration_ms.saturating_mul(1_000));
        self.policy.max_receive_slice_us.min(watchdog_limit)
    }

    /// Validate the policy, the node and the frontend's device type, and build
    /// the lifecycle.
    fn new(
        mut node: RouterNode<'node, M, S, P, R>,
        children: C,
        aps_tables: A,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        if !policy.is_valid() || matches!(parts.supervisor.max_wait_ms(), Some(0)) {
            return Err(RouterAppError::InvalidPolicy);
        }
        if node.device().is_sleepy() || !node.device().rx_on_when_idle() {
            return Err(RouterAppError::NotAlwaysOnDevice);
        }
        let actual = node.device().device_type();
        if actual != K::DEVICE_TYPE {
            return Err(RouterAppError::WrongDeviceType { expected: K::DEVICE_TYPE, actual });
        }
        let now = node.device().mac().monotonic_micros();
        #[cfg(feature = "application-link-key-installation")]
        node.device_mut().set_application_link_key_installation_enabled(A::DURABLE_APPLICATION_KEYS);
        #[cfg(not(feature = "application-link-key-installation"))]
        if A::DURABLE_APPLICATION_KEYS {
            return Err(RouterAppError::ApplicationLinkKeyInstallationUnavailable);
        }
        node.device_mut().set_binding_persistence_enabled(A::DURABLE_APPLICATION_KEYS);
        Ok(Self {
            node,
            children,
            aps_tables,
            #[cfg(feature = "green-power")]
            gp_store: None,
            policy,
            parts,
            last_tick_us: now,
            retry: RetrySchedule::Due,
            retry_delay_ms: policy.join_retry_initial_ms,
            commissioning_attempts: 0,
            secure_rejoin_failures: 0,
            run_again_deadline_us: None,
            last_identifying: None,
            pending_factory_reset: None,
            after_reset: AfterReset::Recommission,
            pending_commits: PendingCommits::default(),
            initialized: false,
            network_activation_pending: false,
            _archetype: PhantomData,
            _observer: PhantomData,
        })
    }

    /// How long the next wait may last: up to the runtime's run-again deadline
    /// and, with `include_retry`, the next commissioning attempt.
    fn next_wait_us(&self, include_retry: bool) -> u32 {
        let now = self.now_us();
        let mut wait_us = self.max_wait_us();
        if let Some(deadline) = self.run_again_deadline_us {
            wait_us = wait_us.min(Self::remaining_us(now, deadline));
        }
        if include_retry {
            match self.retry {
                RetrySchedule::Due => wait_us = 0,
                RetrySchedule::At(deadline) => {
                    wait_us = wait_us.min(Self::remaining_us(now, deadline));
                },
                RetrySchedule::AwaitingRequest => {},
            }
        }
        wait_us
    }

    /// Count a failed secured rejoin, then back off, or factory-reset once the
    /// policy's limit is reached.
    fn note_secure_rejoin_failure(&mut self, failure: Option<StartError>) -> Result<(), RouterAppError> {
        if let Some(error @ StartError::PersistenceFailed(_)) = failure {
            return Err(RouterAppError::Start(error));
        }
        self.secure_rejoin_failures = self.secure_rejoin_failures.saturating_add(1);
        match failure {
            Some(error) => self
                .parts
                .diagnostics
                .record(DiagnosticEvent::SecureRejoinFailed { error, failures: self.secure_rejoin_failures }),
            None => self
                .parts
                .diagnostics
                .record(DiagnosticEvent::SecureRejoinRetryFailed { failures: self.secure_rejoin_failures }),
        }
        if !self.policy.secure_rejoin_limit_reached(self.secure_rejoin_failures) {
            self.parts
                .diagnostics
                .record(DiagnosticEvent::SecureRejoinPending { failures: self.secure_rejoin_failures });
            self.set_status(RouterStatus::Rejoining { archetype: K::ID, failures: self.secure_rejoin_failures });
            self.schedule_secure_rejoin_backoff();
            return Ok(());
        }

        self.parts
            .diagnostics
            .record(DiagnosticEvent::SecureRejoinLimitReached { failures: self.secure_rejoin_failures });
        self.secure_rejoin_failures = 0;
        self.request_factory_reset(AfterReset::Recommission);
        Ok(())
    }

    /// The MAC's monotonic microsecond time.
    fn now_us(&self) -> u32 { self.node.device().mac().monotonic_micros() }

    /// Run one secured rejoin and handle its outcome.
    async fn perform_secure_rejoin(&mut self) -> Result<(), RouterAppError> {
        self.set_status(RouterStatus::Rejoining { archetype: K::ID, failures: self.secure_rejoin_failures });
        let started_us = self.now_us();
        O::on_secure_rejoin_attempt(self.node.device(), started_us);
        let result = await_in_place!(self.node.secure_rejoin());
        O::on_secure_rejoin_result(self.node.device(), result);
        match result {
            Ok(short_address) => {
                self.parts.diagnostics.record(DiagnosticEvent::SecureRejoinSucceeded { short_address });
                self.activate_network(short_address)?;
            },
            Err(error) => self.note_secure_rejoin_failure(Some(error))?,
        }
        Ok(())
    }

    /// After a received or ticked event: save the changed child and APS
    /// tables unless a factory reset is pending, and with `commit_security`
    /// commit the event's security indication.
    async fn persist_after_event(&mut self, commit_security: bool) -> Result<(), RouterAppError> {
        if commit_security {
            self.pending_commits.security_indication = true;
        }
        if self.pending_factory_reset.is_none() {
            self.persist_children_if_dirty()?;
            await_out_of_line!(self.persist_aps_tables_if_dirty())?;
        }
        if commit_security {
            await_out_of_line!(self.node.complete_security_indication_persistence())?;
            self.pending_commits.security_indication = false;
        }
        Ok(())
    }

    /// Save changed APS tables and complete pending application-key and
    /// binding persistence.
    async fn persist_aps_tables_if_dirty(&mut self) -> Result<(), RouterAppError> {
        if self.aps_tables.persist_if_dirty(&mut self.node)? {
            self.parts.diagnostics.record(DiagnosticEvent::ApsTablesSaved);
        }
        self.node.tombstone_retired_application_link_key_replay_counters()?;
        if self.node.device().application_key_persistence_pending() {
            if !A::DURABLE_APPLICATION_KEYS {
                return Err(RouterAppError::ApsTables(aps_table_store::Error::PersistenceRequired));
            }
            self.node.complete_application_key_persistence().await?;
        }
        if self.node.device().binding_persistence_pending() {
            if !A::DURABLE_APPLICATION_KEYS {
                return Err(RouterAppError::ApsTables(aps_table_store::Error::PersistenceRequired));
            }
            self.node.complete_binding_persistence().await?;
        }
        #[cfg(feature = "green-power")]
        self.persist_gp_proxy_table_if_dirty()?;
        Ok(())
    }

    /// Save the child table if it changed.
    fn persist_children_if_dirty(&mut self) -> Result<(), RouterAppError> {
        if self.children.persist_if_dirty(&mut self.node)? {
            self.parts.diagnostics.record(DiagnosticEvent::ChildTableSaved);
        }
        Ok(())
    }

    // Out of line: the Proxy Table snapshot frame must not stack on top of
    // the APS/child journal frames of the caller (TLSR/BL702 chain budgets).
    /// Save the GP Proxy Table if it changed.
    #[cfg(feature = "green-power")]
    #[inline(never)]
    fn persist_gp_proxy_table_if_dirty(&mut self) -> Result<(), RouterAppError> {
        if !Self::GP_ROLE {
            return Ok(());
        }
        let Some(store) = self.gp_store.as_deref_mut() else {
            return Err(RouterAppError::GreenPowerStoreMissing);
        };
        if self.node.device_mut().save_gp_proxy_table_if_dirty(store)? {
            self.parts.diagnostics.record(DiagnosticEvent::GpProxyTableSaved);
        }
        Ok(())
    }

    /// The joined step's bounded receive: process one received frame and
    /// react to its event, returned in `events`, with the durable commits it
    /// requires. [`EventControl::Stop`] once the event ends the step.
    async fn receive_joined<const DEFER_SECURITY: bool>(
        &mut self,
        events: &mut StepEvents,
    ) -> Result<EventControl, RouterAppError> {
        // Tunnel due GP Notifications before blocking on receive, and wake
        // for the next one.
        #[cfg(feature = "green-power")]
        await_out_of_line!(self.node.device_mut().gp_poll());
        let timeout_us = self.joined_wait_us();
        if timeout_us == 0 {
            return Ok(EventControl::Continue);
        }
        let started_us = self.now_us();
        O::on_before_receive(self.node.device(), timeout_us);
        let indication = match await_out_of_line!(self.node.device_mut().receive_timeout(timeout_us)) {
            Ok(indication) => indication,
            Err(MacError::NoData) => return Ok(EventControl::Continue),
            Err(error) => return Err(RouterAppError::Mac(error)),
        };
        let receive_elapsed_us = self.now_us().wrapping_sub(started_us);
        self.parts.diagnostics.record(DiagnosticEvent::FrameReceived);
        O::on_frame_received(self.node.device(), receive_elapsed_us);
        let processed = await_out_of_line!(self.node.process_incoming_deferred_reset(&indication))?;
        let elapsed_us = self.now_us().wrapping_sub(started_us);
        O::on_frame_processed(self.node.device(), processed.as_ref(), elapsed_us);
        let Some(event) = processed else {
            return Ok(EventControl::Continue);
        };
        let commit_security = !DEFER_SECURITY && matches!(event, StackEvent::ApsSecurityIndication(_));
        let control = await_out_of_line!(self.handle_stack_event(&event))?;
        events.incoming = Some(event);
        await_out_of_line!(self.persist_after_event(commit_security))?;
        Ok(control)
    }

    /// Report the online status when the identify state changed.
    fn refresh_online_status(&mut self) {
        if !St::PRESENT || !self.node.device().is_joined() {
            return;
        }
        let identifying = self.node.device().is_identifying(self.node.profile().endpoint());
        if self.last_identifying != Some(identifying) {
            self.last_identifying = Some(identifying);
            self.parts.status.set(RouterStatus::Online {
                archetype: K::ID,
                short_address: self.node.device().short_address(),
                identifying,
            });
        }
    }

    /// Microseconds from `now` until `deadline`, zero once it passed.
    const fn remaining_us(now: u32, deadline: u32) -> u32 {
        if Self::deadline_due(now, deadline) { 0 } else { deadline.wrapping_sub(now) }
    }

    /// Explicit commissioning request (normally a button press).
    ///
    /// Clears a post-Leave wait and any running backoff so Network Steering
    /// (or formation) runs on the next step. Returns `false` and does nothing
    /// while joined or while a factory reset is still pending.
    fn request_commissioning(&mut self) -> bool {
        if self.pending_factory_reset.is_some() || self.node.device().is_joined() {
            return false;
        }
        self.parts.diagnostics.record(DiagnosticEvent::CommissioningRequested);
        self.schedule_immediate_recommission();
        true
    }

    /// Request a factory reset that announces its Leave.
    fn request_factory_reset(&mut self, after: AfterReset) { self.request_reset(after, false); }

    /// `locally`: transmit no NWK Leave. A pending reset that announces its
    /// Leave keeps announcing it.
    fn request_reset(&mut self, after: AfterReset, locally: bool) {
        let leave = if locally { ResetLeave::Local } else { ResetLeave::Announce };
        self.after_reset = if self.pending_factory_reset.is_some() { self.after_reset.max(after) } else { after };
        self.pending_factory_reset = Some(match self.pending_factory_reset {
            Some(ResetLeave::Announce) => ResetLeave::Announce,
            _ => leave,
        });
        self.run_again_deadline_us = None;
        self.last_identifying = None;
        self.set_status(RouterStatus::Resetting { archetype: K::ID });
    }

    /// Factory-reset the node (announcing the Leave or not, as requested) and
    /// clear the child, APS and GP tables.
    async fn reset_network(&mut self) -> Result<(), RouterAppError> {
        if self.pending_factory_reset == Some(ResetLeave::Local) {
            self.node.local_factory_reset().await
        } else {
            self.node.factory_reset().await
        }
        .map_err(RouterAppError::Start)?;
        self.parts.diagnostics.record(DiagnosticEvent::FactoryReset);
        self.clear_children()?;
        self.clear_aps_tables()?;
        self.node.reset_remote_reporting();
        self.run_again_deadline_us = None;
        self.last_identifying = None;
        self.pending_commits = PendingCommits::default();
        self.network_activation_pending = false;
        Ok(())
    }

    /// Restore the durable APS tables and re-apply the replay log over the
    /// keys they install.
    fn restore_aps_tables(&mut self) -> Result<(), RouterAppError> {
        match self.aps_tables.restore(&mut self.node)? {
            ApsRestore::NotApplicable => {},
            ApsRestore::Restored(count) => self.parts.diagnostics.record(DiagnosticEvent::ApsTablesRestored { count }),
            ApsRestore::Discarded(error) => {
                self.parts.diagnostics.record(DiagnosticEvent::ApsTablesDiscarded { error });
            },
        }
        self.node.tombstone_retired_application_link_key_replay_counters()?;
        // Application link keys are installed by the APS-table restore, after
        // startup restored NWK/TCLK state. Re-apply the durable replay log now
        // so those key-pair domains are protected before receive begins.
        self.node.restore_replay_state()?;
        Ok(())
    }

    /// Restore the durable child table.
    fn restore_children(&mut self) -> Result<(), RouterAppError> {
        match self.children.restore(&mut self.node)? {
            ChildRestore::NotApplicable => {},
            #[cfg(feature = "router")]
            ChildRestore::Restored(count) => self.parts.diagnostics.record(DiagnosticEvent::ChildrenRestored { count }),
            #[cfg(feature = "router")]
            ChildRestore::Discarded(error) => {
                self.parts.diagnostics.record(DiagnosticEvent::ChildTableDiscarded { error });
            },
        }
        Ok(())
    }

    // Out of line: the Proxy Table snapshot frame must not stack on top of
    // the APS/child journal frames of the caller (TLSR/BL702 chain budgets).
    /// Restore the durable GP Proxy Table, discarding an unusable one.
    #[cfg(feature = "green-power")]
    #[inline(never)]
    fn restore_gp_proxy_table(&mut self) -> Result<(), RouterAppError> {
        if !Self::GP_ROLE {
            return Ok(());
        }
        let Some(store) = self.gp_store.as_deref_mut() else {
            return Err(RouterAppError::GreenPowerStoreMissing);
        };
        let event = match self.node.device_mut().restore_gp_proxy_table(store) {
            Ok(count) => DiagnosticEvent::GpProxyTableRestored { count },
            Err(error @ (gp_store::Error::Corrupt | gp_store::Error::ForeignNetwork | gp_store::Error::Full)) => {
                self.node.device_mut().clear_persisted_gp_proxy_table(store)?;
                DiagnosticEvent::GpProxyTableDiscarded { error }
            },
            Err(error) => return Err(error.into()),
        };
        self.parts.diagnostics.record(event);
        Ok(())
    }

    /// Whether a commissioning attempt is due now. A due concrete deadline is
    /// consumed (collapsed to [`RetrySchedule::Due`]) so it cannot alias into
    /// the future after a counter wrap.
    fn retry_due(&mut self) -> bool {
        match self.retry {
            RetrySchedule::Due => true,
            RetrySchedule::At(deadline) => {
                let due = Self::deadline_due(self.now_us(), deadline);
                if due {
                    self.retry = RetrySchedule::Due;
                }
                due
            },
            RetrySchedule::AwaitingRequest => false,
        }
    }

    /// Initialize and step forever; an error resets through the supervisor.
    async fn run(&mut self) -> ! {
        if let Err(error) = self.initialize().await {
            self.fatal(error);
        }
        loop {
            // `step` and its `step_deferred_factory_reset*` forwarders are thin
            // enough that LLVM inlines the whole `step_joined` body here. The
            // loop's resume dispatch then re-emits that body on every resume
            // edge, so it must be awaited behind a vtable.
            if let Err(error) = await_out_of_line!(self.step()) {
                self.fatal(error);
            }
        }
    }

    /// Schedule the next commissioning attempt after the current backoff delay
    /// and double the delay.
    fn schedule_failed_attempt(&mut self) {
        let delay_ms = self.retry_delay_ms;
        self.retry = RetrySchedule::At(self.now_us().wrapping_add(delay_ms.saturating_mul(1_000)));
        self.parts
            .diagnostics
            .record(DiagnosticEvent::RetryScheduled { attempt: self.commissioning_attempts.wrapping_add(1), delay_ms });
        self.set_status(RouterStatus::Recommissioning {
            archetype:   K::ID,
            attempt:     self.commissioning_attempts.wrapping_add(1),
            retry_in_ms: delay_ms,
        });
        self.retry_delay_ms = self.retry_delay_ms.saturating_mul(2).min(self.policy.join_retry_max_ms);
    }

    /// Make a fresh commissioning attempt due now.
    fn schedule_immediate_recommission(&mut self) {
        self.retry_delay_ms = self.policy.join_retry_initial_ms;
        self.retry = RetrySchedule::Due;
        self.run_again_deadline_us = None;
        self.last_identifying = None;
        self.parts.diagnostics.record(DiagnosticEvent::RetryScheduled {
            attempt:  self.commissioning_attempts.wrapping_add(1),
            delay_ms: 0,
        });
        self.set_status(RouterStatus::Recommissioning {
            archetype:   K::ID,
            attempt:     self.commissioning_attempts.wrapping_add(1),
            retry_in_ms: 0,
        });
    }

    /// Hold the next runtime secured-rejoin retry back by the current
    /// exponential backoff delay and double it up to `join_retry_max_ms`.
    ///
    /// The runtime retries a pending secured rejoin on its own short timer;
    /// without this gate a router whose network is gone (or which never
    /// gives up, see [`RouterPolicy::secure_rejoin_failure_limit`]) would
    /// transmit a rejoin request every few seconds indefinitely.
    fn schedule_secure_rejoin_backoff(&mut self) {
        let delay_ms = self.retry_delay_ms;
        self.retry = RetrySchedule::At(self.now_us().wrapping_add(delay_ms.saturating_mul(1_000)));
        self.retry_delay_ms = self.retry_delay_ms.saturating_mul(2).min(self.policy.join_retry_max_ms);
    }

    /// Advance a staged leave cascade, or without one the staged child
    /// reassignment, departure and (with `removal`) removal.
    /// [`EventControl::Stop`] once a completed cascade made the router rejoin
    /// or request its factory reset.
    async fn service_child_lifecycle(&mut self, removal: bool) -> Result<EventControl, RouterAppError> {
        match await_out_of_line!(self.service_pending_child_leave_cascade())? {
            LeaveCascadeControl::Completed { rejoin: true } => {
                await_out_of_line!(self.perform_secure_rejoin())?;
                Ok(EventControl::Stop)
            },
            LeaveCascadeControl::Completed { rejoin: false } => {
                self.request_factory_reset(Self::after_leave());
                Ok(EventControl::Stop)
            },
            LeaveCascadeControl::Progress => Ok(EventControl::Continue),
            LeaveCascadeControl::Inactive => {
                await_out_of_line!(self.service_pending_child_reassignment())?;
                await_out_of_line!(self.service_pending_child_departure())?;
                if removal {
                    await_out_of_line!(self.service_pending_child_removal())?;
                }
                Ok(EventControl::Continue)
            },
        }
    }

    /// Advance a staged child departure.
    async fn service_pending_child_departure(&mut self) -> Result<(), RouterAppError> {
        self.tombstone_pending_child_replay_domains()?;
        let _: ChildDepartureOutcome = self.children.service_pending_departure(&mut self.node).await?;
        Ok(())
    }

    /// Advance a staged leave cascade.
    async fn service_pending_child_leave_cascade(&mut self) -> Result<LeaveCascadeControl, RouterAppError> {
        self.tombstone_pending_child_replay_domains()?;
        match self.children.service_pending_leave_cascade(&mut self.node).await? {
            ChildLeaveCascadeOutcome::Progress => Ok(LeaveCascadeControl::Progress),
            ChildLeaveCascadeOutcome::Completed { rejoin } => Ok(LeaveCascadeControl::Completed { rejoin }),
            ChildLeaveCascadeOutcome::None | _ => Ok(LeaveCascadeControl::Inactive),
        }
    }

    /// Advance a staged child reassignment.
    async fn service_pending_child_reassignment(&mut self) -> Result<(), RouterAppError> {
        let _: ChildReassignmentOutcome = self.children.service_pending_reassignment(&mut self.node).await?;
        Ok(())
    }

    /// Advance a staged child removal and record its retries and completion.
    async fn service_pending_child_removal(&mut self) -> Result<(), RouterAppError> {
        self.tombstone_pending_child_replay_domains()?;
        match self.children.service_pending_removal(&mut self.node).await? {
            ChildRemovalOutcome::Retry { child_address, short_address, attempts, error } => self
                .parts
                .diagnostics
                .record(DiagnosticEvent::ChildRemovalRetry { child_address, short_address, attempts, error }),
            ChildRemovalOutcome::Completed { child_address, short_address, attempts, delivered } => self
                .parts
                .diagnostics
                .record(DiagnosticEvent::ChildRemovalCompleted { child_address, short_address, attempts, delivered }),
            ChildRemovalOutcome::None
            | ChildRemovalOutcome::Pending { child_address: _, short_address: _, attempts: _ }
            | _ => {},
        }
        Ok(())
    }

    /// Attach the product-owned durable Proxy Table store.
    #[cfg(feature = "green-power")]
    fn set_gp_store(&mut self, store: &'node mut dyn GpProxyStore) { self.gp_store = Some(store); }

    /// Arm the runtime's run-again deadline.
    fn set_run_again(&mut self, delay_ms: u32) -> Result<(), RouterAppError> {
        if delay_ms > RouterPolicy::max_relative_delay_us().div_euclid(1_000) {
            return Err(RouterAppError::InvalidRunAgainDelay { delay_ms });
        }
        self.run_again_deadline_us = Some(self.now_us().wrapping_add(delay_ms.saturating_mul(1_000)));
        self.parts.diagnostics.record(DiagnosticEvent::RunAgain { delay_ms });
        Ok(())
    }

    /// Report a status to a fitted status sink.
    fn set_status(&mut self, status: RouterStatus) {
        if St::PRESENT {
            self.parts.status.set(status);
        }
    }

    /// Durably stage a child departure the runtime requested.
    fn stage_pending_child_departure(&mut self) -> Result<(), RouterAppError> {
        if self.children.stage_departure(&mut self.node)? {
            self.parts.diagnostics.record(DiagnosticEvent::ChildTableSaved);
        }
        Ok(())
    }

    /// Durably stage a leave cascade the runtime requested.
    fn stage_pending_child_leave_cascade(&mut self) -> Result<(), RouterAppError> {
        if self.children.stage_leave_cascade(&mut self.node)? {
            self.parts.diagnostics.record(DiagnosticEvent::ChildTableSaved);
        }
        Ok(())
    }

    /// Durably stage a child reassignment the runtime requested.
    fn stage_pending_child_reassignment(&mut self) -> Result<(), RouterAppError> {
        if self.children.stage_reassignment(&mut self.node)? {
            self.parts.diagnostics.record(DiagnosticEvent::ChildTableSaved);
        }
        Ok(())
    }

    /// One finite step, then commit a network reset it requested.
    async fn step(&mut self) -> Result<StepEvents, RouterAppError> {
        let events = self.step_deferred_factory_reset().await?;
        self.complete_pending_factory_reset_and_recommission().await?;
        Ok(events)
    }

    /// One finite step; a requested network reset stays pending.
    async fn step_deferred_factory_reset(&mut self) -> Result<StepEvents, RouterAppError> {
        self.step_deferred_factory_reset_mode::<false>().await
    }

    /// One finite step; a requested network reset stays pending. With
    /// `DEFER_SECURITY` the Trust Center frontend commits a security indication
    /// itself.
    async fn step_deferred_factory_reset_mode<const DEFER_SECURITY: bool>(
        &mut self,
    ) -> Result<StepEvents, RouterAppError> {
        if !self.initialized {
            return Err(RouterAppError::NotInitialized);
        }
        if self.pending_factory_reset.is_some() {
            Ok(StepEvents::default())
        } else if self.node.device().is_joined() {
            if self.network_activation_pending {
                self.activate_network(self.node.device().short_address())?;
            }
            self.step_joined::<DEFER_SECURITY>().await
        } else {
            self.step_unjoined().await
        }
    }

    /// The joined step: durability barriers, child lifecycle, one bounded
    /// receive, parent-command staging and one tick.
    async fn step_joined<const DEFER_SECURITY: bool>(&mut self) -> Result<StepEvents, RouterAppError> {
        let mut events = StepEvents::default();
        self.parts.supervisor.heartbeat();
        await_out_of_line!(self.complete_pending_receive_durability::<DEFER_SECURITY>())?;
        await_out_of_line!(self.persist_aps_tables_if_dirty())?;
        if matches!(await_out_of_line!(self.service_child_lifecycle(true))?, EventControl::Stop) {
            return Ok(events);
        }
        if matches!(await_out_of_line!(self.receive_joined::<DEFER_SECURITY>(&mut events))?, EventControl::Stop) {
            self.parts.supervisor.heartbeat();
            return Ok(events);
        }

        // Parent command servicing surrounds receive_timeout and may mutate
        // the child table even when no normal data indication arrived.
        self.stage_pending_child_leave_cascade()?;
        self.stage_pending_child_reassignment()?;
        self.stage_pending_child_departure()?;
        self.pending_commits.child_lifecycle_replay = true;
        self.persist_children_if_dirty()?;
        await_out_of_line!(self.node.complete_child_nwk_lifecycle_persistence())?;
        self.pending_commits.child_lifecycle_replay = false;
        if matches!(await_out_of_line!(self.service_child_lifecycle(false))?, EventControl::Stop) {
            return Ok(events);
        }
        await_out_of_line!(self.persist_aps_tables_if_dirty())?;

        await_out_of_line!(self.tick_joined::<DEFER_SECURITY>(&mut events))?;
        self.parts.supervisor.heartbeat();
        Ok(events)
    }

    /// The unjoined step: a due commissioning attempt, or the secured-rejoin
    /// backoff, then one tick.
    async fn step_unjoined(&mut self) -> Result<StepEvents, RouterAppError> {
        let mut events = StepEvents::default();
        self.parts.supervisor.heartbeat();

        // Evaluate (and consume) the deadline on every unjoined step, also
        // while a secured rejoin is pending, so it cannot age past half range.
        let retry_due = self.retry_due();
        let rejoin_pending = self.node.device().secure_rejoin_pending();
        if !rejoin_pending && retry_due {
            await_out_of_line!(self.attempt_start())?;
            self.parts.supervisor.heartbeat();
            return Ok(events);
        }
        let backoff_elapsed = if rejoin_pending && let RetrySchedule::At(deadline) = self.retry {
            // Secured-rejoin backoff: do not tick (the tick would let the
            // runtime transmit its next rejoin request) until the deadline.
            let backoff_us = Self::remaining_us(self.now_us(), deadline).min(self.max_wait_us());
            if backoff_us != 0 {
                await_out_of_line!(self.node.device_mut().mac_mut().delay_micros(backoff_us));
            }
            self.run_again_deadline_us = None;
            self.parts.supervisor.heartbeat();
            if !self.retry_due() {
                return Ok(events);
            }
            true
        } else {
            false
        };

        let wait_us = if backoff_elapsed { 0 } else { self.next_wait_us(!rejoin_pending) };
        if wait_us != 0 {
            await_out_of_line!(self.node.device_mut().mac_mut().delay_micros(wait_us));
        }

        let elapsed_secs = self.elapsed_tick_secs();
        self.run_again_deadline_us = None;
        let result = await_out_of_line!(K::tick(&mut self.node, elapsed_secs))?;
        await_out_of_line!(self.handle_tick_result(elapsed_secs, result, &mut events))?;
        // An unjoined parent cannot admit or age children. In particular, do
        // not let the role state's initially-dirty empty table overwrite a
        // valid durable snapshot while a persisted secured rejoin is retrying.
        // A successful Joined event restores the snapshot before the next
        // receive; a real recommission path clears it explicitly.
        self.parts.supervisor.heartbeat();
        Ok(events)
    }

    /// Whether a stored GP Proxy Table holds entries or is unreadable (and so
    /// must be rewritten empty). Only a flash failure is an error.
    #[cfg(feature = "green-power")]
    fn stored_gp_proxy_table_needs_clear(store: &mut dyn GpProxyStore) -> Result<bool, RouterAppError> {
        let mut snapshot = PersistentGpProxyTable::default();
        match store.load_into(&mut snapshot) {
            Ok(loaded) => Ok(loaded && !snapshot.is_empty()),
            Err(gp_store::Error::Hardware) => Err(gp_store::Error::Hardware.into()),
            Err(_) => Ok(true),
        }
    }

    /// The joined step's runtime tick, its event returned in `events`, with
    /// the durable commits it requires.
    async fn tick_joined<const DEFER_SECURITY: bool>(&mut self, events: &mut StepEvents) -> Result<(), RouterAppError> {
        let elapsed_secs = self.elapsed_tick_secs();
        self.run_again_deadline_us = None;
        let result = await_out_of_line!(K::tick(&mut self.node, elapsed_secs))?;
        let control = await_out_of_line!(self.handle_tick_result(elapsed_secs, result, events))?;
        let commit_security = !DEFER_SECURITY && matches!(events.tick, Some(StackEvent::ApsSecurityIndication(_)));
        await_out_of_line!(self.persist_after_event(commit_security))?;
        if matches!(control, EventControl::Continue) {
            self.refresh_online_status();
        }
        Ok(())
    }

    /// Retire the replay domains of the children a pending removal or
    /// departure retires.
    fn tombstone_pending_child_replay_domains(&mut self) -> Result<(), RouterAppError> {
        let addresses = self.children.pending_replay_tombstones(&self.node)?;
        for address in addresses.into_iter().flatten() {
            self.node.tombstone_replay_counters(ReplayCounterTombstone::Device(address))?;
        }
        Ok(())
    }

    /// Retire the replay counters of retired network, global APS and (on a
    /// joining node) Trust Center link keys.
    fn tombstone_retired_core_key_replay_counters(&mut self) -> Result<(), RouterAppError> {
        self.node.tombstone_retired_network_key_replay_counters()?;
        self.node.tombstone_retired_global_aps_key_replay_counters()?;
        if K::DEVICE_TYPE != DeviceType::Coordinator {
            self.node.tombstone_retired_trust_center_link_key_replay_counters()?;
        }
        Ok(())
    }

    /// Complete an urgent product-requested reset before yielding to the
    /// normal receive/retry loop.
    ///
    /// The security journal is reset first through [`node::Node`], then any
    /// persistent child table is cleared. Only after both operations succeed
    /// is fresh commissioning made immediately due. This ordering lets a
    /// composition root call the operation before [`Self::step`] even when an
    /// older retry deadline is already due.
    async fn urgent_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.request_factory_reset(AfterReset::Recommission);
        self.complete_pending_factory_reset_and_recommission().await
    }

    /// [`Self::urgent_factory_reset_and_recommission`] without transmitting
    /// the NWK Leave (the coordinator frontends').
    #[cfg(feature = "router")]
    async fn urgent_local_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.request_reset(AfterReset::Recommission, true);
        self.complete_pending_factory_reset_and_recommission().await
    }
}

/// The lifecycle of [`RelayRouterApp`].
#[cfg(feature = "router")]
type RelayCore<'node, M, S, P, St, Sv, D, O> =
    RouterCore<'node, M, S, P, RelayRouter, NoChildren, NoApsTables, RelayArchetype, St, Sv, D, O>;

/// The lifecycle of [`AlwaysOnEndDeviceApp`].
type AlwaysOnEndDeviceCore<'node, M, S, P, St, Sv, D, O> =
    RouterCore<'node, M, S, P, EndDevice, NoChildren, NoApsTables, AlwaysOnEndDeviceArchetype, St, Sv, D, O>;

/// Mains-powered, non-routing Zigbee end-device application.
///
/// This frontend is intentionally distinct from the router frontends: its
/// [`zigbee_runtime::role::EndDevice`] role accepts only
/// [`DeviceType::EndDevice`], carries no routing or child-serving state, and
/// uses Network Steering for fresh join and persisted rejoin. Construction
/// rejects a sleepy or receiver-off device, so an `AlwaysOnEndDeviceApp`
/// cannot advertise `macRxOnWhenIdle = false`.
pub struct AlwaysOnEndDeviceApp<'node, M, S, P, St, Sv, D, O = NoObserver>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, EndDevice>,
{
    /// The shared lifecycle.
    core: AlwaysOnEndDeviceCore<'node, M, S, P, St, Sv, D, O>,
}

impl<'node, M, S, P, St, Sv, D, O> AlwaysOnEndDeviceApp<'node, M, S, P, St, Sv, D, O>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, EndDevice>,
{
    /// Whether the node is factory-new after a Leave and waits for
    /// [`Self::request_commissioning`].
    #[inline]
    pub const fn awaiting_commissioning_request(&self) -> bool { self.core.awaiting_commissioning_request() }

    /// Commit a pending factory reset, then schedule what follows it.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn complete_pending_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.complete_pending_factory_reset_and_recommission().await
    }

    #[inline]
    pub const fn factory_reset_pending(&self) -> bool { self.core.factory_reset_pending() }

    /// Initialize the lifecycle and run the first commissioning attempt.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt. A network reset the stack requested fails as in
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    #[inline]
    pub async fn initialize(&mut self) -> Result<(), RouterAppError> { self.core.initialize().await }

    /// Initialize without committing an automatically requested network
    /// reset. Safety-critical composition roots can make fitted outputs and
    /// application state durable before calling
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt.
    #[inline]
    pub async fn initialize_deferred_factory_reset(&mut self) -> Result<(), RouterAppError> {
        self.core.initialize_deferred_factory_reset().await
    }

    /// Construct with a statically selected non-default observer type `O`.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed(
        node: RouterNode<'node, M, S, P, EndDevice>,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Ok(Self { core: RouterCore::new(node, NoChildren, NoApsTables, policy, parts)? })
    }

    #[inline]
    pub const fn node(&self) -> &RouterNode<'node, M, S, P, EndDevice> { &self.core.node }

    #[inline]
    pub const fn node_mut(&mut self) -> &mut RouterNode<'node, M, S, P, EndDevice> { &mut self.core.node }

    #[inline]
    pub const fn parts(&self) -> &RouterParts<St, Sv, D> { &self.core.parts }

    #[inline]
    pub const fn parts_mut(&mut self) -> &mut RouterParts<St, Sv, D> { &mut self.core.parts }

    /// Explicitly request commissioning, normally from a button press.
    ///
    /// After a Leave without rejoin (or Trust Center Remove-Device) the node
    /// stays factory-new and performs no automatic network search until this
    /// is called. It also clears a running retry backoff so the next
    /// [`Self::step`] attempts immediately. Returns `false` while joined or
    /// while a factory reset is still pending.
    #[inline]
    pub fn request_commissioning(&mut self) -> bool { self.core.request_commissioning() }

    #[inline]
    pub async fn run(&mut self) -> ! { self.core.run().await }

    /// Run one finite step: bounded receive, child lifecycle, one runtime
    /// tick, then commit any network reset the stack requested.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step(&mut self) -> Result<StepEvents, RouterAppError> { self.core.step().await }

    /// Run one finite step while deferring any network reset requested by the
    /// stack until the composition root has completed its safety transaction.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step_deferred_factory_reset(&mut self) -> Result<StepEvents, RouterAppError> {
        self.core.step_deferred_factory_reset().await
    }

    /// Urgently factory-reset durable network state and schedule fresh
    /// Network Steering before the next [`Self::step`].
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn urgent_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.urgent_factory_reset_and_recommission().await
    }
}

impl<'node, M, S, P, St, Sv, D> AlwaysOnEndDeviceApp<'node, M, S, P, St, Sv, D, NoObserver>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
{
    /// Construct with the default observer.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new(
        node: RouterNode<'node, M, S, P, EndDevice>,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed(node, policy, parts)
    }
}

/// Forwarding-only router application.
#[cfg(feature = "router")]
pub struct RelayRouterApp<'node, M, S, P, St, Sv, D, O = NoObserver>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, RelayRouter>,
{
    /// The shared lifecycle.
    core: RelayCore<'node, M, S, P, St, Sv, D, O>,
}

#[cfg(feature = "router")]
impl<'node, M, S, P, St, Sv, D, O> RelayRouterApp<'node, M, S, P, St, Sv, D, O>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, RelayRouter>,
{
    /// Whether the node is factory-new after a Leave and waits for
    /// [`Self::request_commissioning`].
    #[inline]
    pub const fn awaiting_commissioning_request(&self) -> bool { self.core.awaiting_commissioning_request() }

    #[inline]
    pub const fn children(&self) -> &NoChildren { &self.core.children }

    /// Commit a pending factory reset, then schedule what follows it.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn complete_pending_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.complete_pending_factory_reset_and_recommission().await
    }

    #[inline]
    pub const fn factory_reset_pending(&self) -> bool { self.core.factory_reset_pending() }

    /// Initialize the lifecycle and run the first commissioning attempt.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt. A network reset the stack requested fails as in
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    #[inline]
    pub async fn initialize(&mut self) -> Result<(), RouterAppError> { self.core.initialize().await }

    /// Initialize without committing an automatically requested network reset;
    /// complete it with
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt.
    #[inline]
    pub async fn initialize_deferred_factory_reset(&mut self) -> Result<(), RouterAppError> {
        self.core.initialize_deferred_factory_reset().await
    }

    /// Construct with a statically selected non-default observer type `O`.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed(
        node: RouterNode<'node, M, S, P, RelayRouter>,
        children: NoChildren,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Ok(Self { core: RouterCore::new(node, children, NoApsTables, policy, parts)? })
    }

    #[inline]
    pub const fn node(&self) -> &RouterNode<'node, M, S, P, RelayRouter> { &self.core.node }

    #[inline]
    pub const fn node_mut(&mut self) -> &mut RouterNode<'node, M, S, P, RelayRouter> { &mut self.core.node }

    #[inline]
    pub const fn parts(&self) -> &RouterParts<St, Sv, D> { &self.core.parts }

    #[inline]
    pub const fn parts_mut(&mut self) -> &mut RouterParts<St, Sv, D> { &mut self.core.parts }

    /// Explicitly request commissioning, normally from a button press.
    ///
    /// After a Leave without rejoin (or Trust Center Remove-Device) the node
    /// stays factory-new and performs no automatic network search until this
    /// is called. It also clears a running retry backoff so the next
    /// [`Self::step`] attempts immediately. Returns `false` while joined or
    /// while a factory reset is still pending.
    #[inline]
    pub fn request_commissioning(&mut self) -> bool { self.core.request_commissioning() }

    #[inline]
    pub async fn run(&mut self) -> ! { self.core.run().await }

    /// Attach the product-owned durable Green Power Proxy Table store.
    /// Required before [`Self::run`]/`step` when `green-power` is enabled.
    #[cfg(feature = "green-power")]
    #[inline]
    pub fn set_green_power_store(&mut self, store: &'node mut dyn GpProxyStore) { self.core.set_gp_store(store); }

    /// Run one finite step: bounded receive, child lifecycle, one runtime
    /// tick, then commit any network reset the stack requested.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step(&mut self) -> Result<StepEvents, RouterAppError> { self.core.step().await }

    /// Run one finite step while deferring any network reset requested by the
    /// stack until the composition root has completed its safety transaction.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step_deferred_factory_reset(&mut self) -> Result<StepEvents, RouterAppError> {
        self.core.step_deferred_factory_reset().await
    }

    /// Urgently factory-reset durable network state and schedule fresh
    /// Network Steering.
    ///
    /// Call this directly from the product event loop before [`Self::step`]
    /// when a fitted control requests reset. The operation itself never starts
    /// steering: the next `step()` owns the fresh commissioning attempt after
    /// the security journal reset has completed.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn urgent_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.urgent_factory_reset_and_recommission().await
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, St, Sv, D> RelayRouterApp<'node, M, S, P, St, Sv, D, NoObserver>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
{
    /// Construct with the default observer.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new(
        node: RouterNode<'node, M, S, P, RelayRouter>,
        children: NoChildren,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed(node, children, policy, parts)
    }
}

/// The lifecycle of [`ParentRouterApp`].
#[cfg(feature = "router")]
type ParentCore<'node, M, S, P, C, A, St, Sv, D, O> =
    RouterCore<'node, M, S, P, Router, PersistentChildren<C>, A, ParentArchetype, St, Sv, D, O>;

/// Child-capable persistent router application.
#[cfg(feature = "router")]
pub struct ParentRouterApp<'node, M, S, P, C, St, Sv, D, O = NoObserver, A = NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
{
    /// The shared lifecycle.
    core: ParentCore<'node, M, S, P, C, A, St, Sv, D, O>,
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D, O, A> ParentRouterApp<'node, M, S, P, C, St, Sv, D, O, A>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
    A: ApsTableLifecycle<M, S, P, Router>,
{
    #[inline]
    pub const fn aps_tables(&self) -> &A { &self.core.aps_tables }

    #[inline]
    pub const fn aps_tables_mut(&mut self) -> &mut A { &mut self.core.aps_tables }

    /// Whether the node is factory-new after a Leave and waits for
    /// [`Self::request_commissioning`].
    #[inline]
    pub const fn awaiting_commissioning_request(&self) -> bool { self.core.awaiting_commissioning_request() }

    #[inline]
    pub const fn children(&self) -> &PersistentChildren<C> { &self.core.children }

    #[inline]
    pub const fn children_mut(&mut self) -> &mut PersistentChildren<C> { &mut self.core.children }

    /// Commit a pending factory reset, then schedule what follows it.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn complete_pending_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.complete_pending_factory_reset_and_recommission().await
    }

    #[inline]
    pub const fn factory_reset_pending(&self) -> bool { self.core.factory_reset_pending() }

    /// Initialize the lifecycle and run the first commissioning attempt.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt. A network reset the stack requested fails as in
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    #[inline]
    pub async fn initialize(&mut self) -> Result<(), RouterAppError> { self.core.initialize().await }

    /// Initialize without committing an automatically requested network reset;
    /// complete it with
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt.
    #[inline]
    pub async fn initialize_deferred_factory_reset(&mut self) -> Result<(), RouterAppError> {
        self.core.initialize_deferred_factory_reset().await
    }

    /// Construct with a statically selected non-default observer type `O`.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed_with_aps_tables(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Ok(Self { core: RouterCore::new(node, children, aps_tables, policy, parts)? })
    }

    #[inline]
    pub const fn node(&self) -> &RouterNode<'node, M, S, P, Router> { &self.core.node }

    #[inline]
    pub const fn node_mut(&mut self) -> &mut RouterNode<'node, M, S, P, Router> { &mut self.core.node }

    #[inline]
    pub const fn parts(&self) -> &RouterParts<St, Sv, D> { &self.core.parts }

    #[inline]
    pub const fn parts_mut(&mut self) -> &mut RouterParts<St, Sv, D> { &mut self.core.parts }

    /// Explicitly request commissioning, normally from a button press.
    ///
    /// After a Leave without rejoin (or Trust Center Remove-Device) the node
    /// stays factory-new and performs no automatic network search until this
    /// is called. It also clears a running retry backoff so the next
    /// [`Self::step`] attempts immediately. Returns `false` while joined or
    /// while a factory reset is still pending.
    #[inline]
    pub fn request_commissioning(&mut self) -> bool { self.core.request_commissioning() }

    #[inline]
    pub async fn run(&mut self) -> ! { self.core.run().await }

    /// Attach the product-owned durable Green Power Proxy Table store.
    /// Required before [`Self::run`]/`step` when `green-power` is enabled.
    #[cfg(feature = "green-power")]
    #[inline]
    pub fn set_green_power_store(&mut self, store: &'node mut dyn GpProxyStore) { self.core.set_gp_store(store); }

    /// Run one finite step: bounded receive, child lifecycle, one runtime
    /// tick, then commit any network reset the stack requested.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step(&mut self) -> Result<StepEvents, RouterAppError> { self.core.step().await }

    /// Run one finite step while deferring any network reset requested by the
    /// stack until the composition root has completed its safety transaction.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step_deferred_factory_reset(&mut self) -> Result<StepEvents, RouterAppError> {
        self.core.step_deferred_factory_reset().await
    }

    /// Urgently factory-reset durable network and child state, then schedule
    /// fresh Network Steering.
    ///
    /// Call this directly from the product event loop before [`Self::step`].
    /// The journal-aware node reset and persistent child clear both complete
    /// before the next `step()` can begin steering.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn urgent_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.urgent_factory_reset_and_recommission().await
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D, O> ParentRouterApp<'node, M, S, P, C, St, Sv, D, O, NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
{
    /// Construct with a statically selected non-default observer type `O`.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed_with_aps_tables(node, children, NoApsTables, policy, parts)
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D> ParentRouterApp<'node, M, S, P, C, St, Sv, D, NoObserver, NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
{
    /// Construct with the default observer.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed(node, children, policy, parts)
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D, A> ParentRouterApp<'node, M, S, P, C, St, Sv, D, NoObserver, A>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    A: ApsTableLifecycle<M, S, P, Router>,
{
    /// Construct with durable APS binding/group tables.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_with_aps_tables(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed_with_aps_tables(node, children, aps_tables, policy, parts)
    }
}

/// Coordinator frontend with an authoritative, durable Zigbee Trust Center.
#[cfg(feature = "trust-center")]
pub struct TrustCenterCoordinatorApp<'node, M, S, P, C, T, St, Sv, D, O = NoObserver, A = NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    T: TrustCenterDeviceStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
{
    /// The coordinator frontend the Trust Center runs on.
    coordinator: CoordinatorApp<'node, M, S, P, C, St, Sv, D, O, A>,
    /// A child that left locally, whose departure completes after the security
    /// indication's durable commit.
    pending_local_child_departure_completion: Option<[u8; 8]>,
    /// The durable Trust Center.
    trust_center: TrustCenterRuntime<T>,
}

#[cfg(feature = "trust-center")]
impl<'node, M, S, P, C, T, St, Sv, D, O, A> TrustCenterCoordinatorApp<'node, M, S, P, C, T, St, Sv, D, O, A>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    T: TrustCenterDeviceStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
    A: ApsTableLifecycle<M, S, P, Router>,
{
    /// Stop refusing `address`: drop its deny-list entry or removal
    /// tombstone from the security store, then from the Trust Center.
    /// Whether there was one.
    ///
    /// # Errors
    ///
    /// Returns the security store's error; nothing changes then.
    #[inline]
    pub fn allow_device(&mut self, address: [u8; 8]) -> Result<bool, RouterAppError> {
        if !self.trust_center.denied_devices().iter().any(|entry| entry.address == address) {
            return Ok(false);
        }
        let _: usize = self.coordinator.node_mut().retain_denied_devices(&|entry| entry.address != address)?;
        Ok(self.trust_center.forget_denied_device(&address))
    }

    /// See [`CoordinatorApp::awaiting_commissioning_request`].
    #[inline]
    pub const fn awaiting_commissioning_request(&self) -> bool { self.coordinator.awaiting_commissioning_request() }

    /// Commit a pending factory reset, then schedule what follows it.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn complete_pending_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        if !self.coordinator.factory_reset_pending() {
            return Ok(());
        }
        // Commit the factory-new security record first. If power fails before
        // that commit, every auxiliary journal is still intact and the old
        // network can resume. Once it commits, startup clears stale
        // Trust-Center/child/APS state before any fresh formation.
        self.coordinator.complete_pending_factory_reset_and_recommission().await?;
        self.trust_center.clear(self.coordinator.node_mut().device_mut())?;
        Ok(())
    }

    /// Finish the durable commit of a security indication and of a local child
    /// departure it completed.
    async fn complete_pending_security_indication_durability(&mut self) -> Result<(), RouterAppError> {
        if self.coordinator.core.pending_commits.security_indication {
            self.service_trust_center_replay_retirements()?;
            self.coordinator.node_mut().complete_security_indication_persistence().await?;
            self.coordinator.core.pending_commits.security_indication = false;
        }
        if let Some(child_address) = self.pending_local_child_departure_completion {
            let core = &mut self.coordinator.core;
            core.children.complete_local_departure(&mut core.node, child_address)?;
            self.pending_local_child_departure_completion = None;
        }
        Ok(())
    }

    #[inline]
    pub const fn coordinator(&self) -> &CoordinatorApp<'node, M, S, P, C, St, Sv, D, O, A> { &self.coordinator }

    #[inline]
    pub const fn coordinator_mut(&mut self) -> &mut CoordinatorApp<'node, M, S, P, C, St, Sv, D, O, A> {
        &mut self.coordinator
    }

    /// The devices the Trust Center refuses
    /// ([`TrustCenterRuntime::denied_devices`]).
    #[inline]
    #[must_use = "the list is only read"]
    pub fn denied_devices(&self) -> &[DeniedDevice] { self.trust_center.denied_devices() }

    /// Refuse `address` from now on as `kind` (the owner's deny list, or the
    /// tombstone of a removed device), durably first: the security store
    /// keeps the entry (dropping the oldest tombstone when the list is full)
    /// before the Trust Center applies it. A device on the list cannot take
    /// back a network key it already holds; its joins and rejoins are refused
    /// and its key requests ignored.
    ///
    /// # Errors
    ///
    /// Returns the Trust Center's error for an invalid address or a list
    /// full of blocked devices, and the security store's error; nothing
    /// changes then (an evicted tombstone may be gone from the store).
    #[inline]
    pub fn deny_device(&mut self, address: [u8; 8], kind: DenyKind) -> Result<(), RouterAppError> {
        let (entry, evicted) =
            self.trust_center.stage_denied_device(self.coordinator.node().device(), address, kind)?;
        if let Some(gone) = evicted {
            let _: usize = self.coordinator.node_mut().retain_denied_devices(&|kept| kept.address != gone)?;
            let _: bool = self.trust_center.forget_denied_device(&gone);
        }
        self.coordinator.node_mut().commit_denied_device(entry)?;
        self.trust_center.complete_denied_device(entry, evicted);
        Ok(())
    }

    /// Initialize the Trust Center once the coordinator is joined (retried
    /// until it succeeds).
    async fn ensure_trust_center_initialized(&mut self) -> Result<(), RouterAppError> {
        if self.coordinator.factory_reset_pending()
            || !self.coordinator.node().device().is_joined()
            || self.trust_center.is_initialized()
        {
            return Ok(());
        }
        let (device, replay_store) = self.coordinator.node_mut().device_and_security_store_mut();
        self.trust_center.initialize_with_security_store(device, replay_store).await?;
        self.service_trust_center_replay_retirements()?;
        self.service_network_key_rotation(false)?;
        self.stage_pending_trust_center_child_removal()
    }

    #[inline]
    pub const fn factory_reset_pending(&self) -> bool { self.coordinator.factory_reset_pending() }

    /// Feed the step's device announcements and APS security indications to
    /// the Trust Center.
    async fn handle_security_events(&mut self, events: &StepEvents) -> Result<(), RouterAppError> {
        for event in events.iter() {
            if let StackEvent::DeviceAnnounced { address, short_address, capabilities } = *event {
                self.trust_center.handle_device_announce(
                    self.coordinator.node().device(),
                    address,
                    short_address,
                    capabilities,
                )?;
            }
            if let StackEvent::ApsSecurityIndication(indication) = *event {
                self.coordinator.core.pending_commits.security_indication = true;
                let own_address = self.coordinator.node().device().bdb().zdo().nwk().nib().ieee_address;
                let local_child_departure = if let apsme::SecurityIndication::UpdateDevice(update) = indication
                    && update.status == ApsUpdateDeviceStatus::DeviceLeft
                    && update.source_address == own_address
                {
                    Some(update.device_address)
                } else {
                    None
                };
                if let Err(error) =
                    self.trust_center.handle_indication(self.coordinator.node_mut().device_mut(), indication).await
                {
                    // Nothing of it is durable: abandon it (no replay floor,
                    // no ACK), so the sender's APS retry (or the regenerated
                    // local departure) delivers it again. Left open, the APS
                    // layer would drop every later frame until a reboot.
                    self.coordinator.core.pending_commits.security_indication = false;
                    self.coordinator.node_mut().device_mut().abort_security_indication_persistence();
                    return Err(error.into());
                }
                // The Trust Center journal holds it: a failed retirement or
                // removal staging leaves its durable commit open, so the next
                // step retries the retirement before it commits the replay
                // floor and sends the ACK.
                self.service_trust_center_replay_retirements()?;
                self.stage_pending_trust_center_child_removal()?;
                self.pending_local_child_departure_completion = local_child_departure;
                self.complete_pending_security_indication_durability().await?;
            }
        }
        Ok(())
    }

    /// Initialize the lifecycle and run the first commissioning attempt.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt. A network reset the stack requested fails as in
    /// [`Self::complete_pending_factory_reset_and_recommission`]. With the
    /// Trust Center, also the error of clearing or initializing its durable
    /// state.
    #[inline]
    pub async fn initialize(&mut self) -> Result<(), RouterAppError> {
        let commissioned = self.coordinator.node_mut().load_security_state()?.is_some_and(|state| state.commissioned);
        if !commissioned {
            // The factory-new security record is the cross-journal reset
            // tombstone. Clear a possibly stale same-EPID Trust Center table
            // before formation can make it look current again.
            self.trust_center.clear(self.coordinator.node_mut().device_mut())?;
        }
        self.coordinator.initialize().await?;
        self.ensure_trust_center_initialized().await?;
        Ok(())
    }

    /// Initialize without committing an automatically requested network reset;
    /// complete it with
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt. With the Trust Center, also
    /// the error of clearing or initializing its durable state.
    #[inline]
    pub async fn initialize_deferred_factory_reset(&mut self) -> Result<(), RouterAppError> {
        let commissioned = self.coordinator.node_mut().load_security_state()?.is_some_and(|state| state.commissioned);
        if !commissioned {
            self.trust_center.clear(self.coordinator.node_mut().device_mut())?;
        }
        self.coordinator.initialize_deferred_factory_reset().await?;
        self.ensure_trust_center_initialized().await?;
        Ok(())
    }

    /// Construct with durable APS binding/group tables and a statically
    /// selected non-default observer type `O`.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed_with_aps_tables(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        trust_center_store: T,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Ok(Self {
            coordinator: CoordinatorApp::new_observed_with_aps_tables(node, children, aps_tables, policy, parts)?,
            trust_center: TrustCenterRuntime::new(trust_center_store),
            pending_local_child_departure_completion: None,
        })
    }

    /// [`Self::new_observed_with_aps_tables`] directly into caller-provided
    /// (normally static) storage. The Trust Center runtime (about 40 KiB
    /// with `ncp-capacity`) is initialized in place instead of being built
    /// on the stack and moved; only the coordinator frontend is moved.
    /// On an error `dst` stays uninitialized.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature. `dst` then stays uninitialized.
    #[inline]
    pub fn new_observed_with_aps_tables_into<'slot>(
        dst: &'slot mut MaybeUninit<Self>,
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        trust_center_store: T,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<&'slot mut Self, RouterAppError> {
        let coordinator = CoordinatorApp::new_observed_with_aps_tables(node, children, aps_tables, policy, parts)?;
        let slot = dst.as_mut_ptr();
        // SAFETY: `slot` points to storage for `Self`; taking a field's
        // address reads nothing.
        let coordinator_slot = unsafe { &raw mut (*slot).coordinator };
        // SAFETY: as above.
        let trust_center_slot = unsafe { &raw mut (*slot).trust_center };
        // SAFETY: as above.
        let departure_slot = unsafe { &raw mut (*slot).pending_local_child_departure_completion };
        // SAFETY: the field is valid, aligned, uninitialized storage, written
        // once.
        unsafe { coordinator_slot.write(coordinator) }
        // SAFETY: as above, the contract of `write_into`.
        unsafe { TrustCenterRuntime::write_into(trust_center_slot, trust_center_store) }
        // SAFETY: as above.
        unsafe { departure_slot.write(None) }
        // SAFETY: every field of `dst` was written above.
        let app = unsafe { dst.assume_init_mut() };
        // Every field is written above; a new field must be added there.
        let &mut Self { coordinator: _, trust_center: _, pending_local_child_departure_completion: _ } = app;
        Ok(app)
    }

    #[inline]
    pub const fn node(&self) -> &RouterNode<'node, M, S, P, Router> { self.coordinator.node() }

    #[inline]
    pub const fn node_mut(&mut self) -> &mut RouterNode<'node, M, S, P, Router> { self.coordinator.node_mut() }

    /// Provision the link key derived from `install_code` for the joining
    /// device `address`; returns the key.
    ///
    /// # Errors
    ///
    /// Returns the Trust Center runtime's error for an invalid install code or
    /// a full or failing device store, and the error of retiring the replaced
    /// key's replay counters.
    #[inline]
    pub fn provision_install_code(
        &mut self,
        address: [u8; 8],
        install_code: &[u8],
    ) -> Result<[u8; 16], RouterAppError> {
        let key = self.trust_center.provision_install_code(
            self.coordinator.node_mut().device_mut(),
            address,
            install_code,
        )?;
        self.coordinator.node_mut().tombstone_retired_trust_center_link_key_replay_counters()?;
        Ok(key)
    }

    /// Provision a unique Trust Center link key for the joining device
    /// `address`.
    ///
    /// # Errors
    ///
    /// Returns the Trust Center runtime's error for a full or failing device
    /// store, and the error of retiring the replaced key's replay counters.
    #[inline]
    pub fn provision_trust_center_link_key(&mut self, address: [u8; 8], key: [u8; 16]) -> Result<(), RouterAppError> {
        self.trust_center.provision_link_key(self.coordinator.node_mut().device_mut(), address, key)?;
        self.coordinator.node_mut().tombstone_retired_trust_center_link_key_replay_counters()?;
        Ok(())
    }

    /// See [`CoordinatorApp::request_commissioning`].
    #[inline]
    pub fn request_commissioning(&mut self) -> bool { self.coordinator.request_commissioning() }

    /// Start a centralized Network-Key rotation using the configured BDB
    /// broadcast/unicast update method.
    ///
    /// The staged key and Trust Center intent are committed in separate
    /// journals with recovery ordering; normal `step()` calls perform
    /// distribution, Switch-Key, activation, and transaction cleanup.
    ///
    /// # Errors
    ///
    /// Returns the error of initializing the Trust Center and of preparing,
    /// checkpointing or committing the rotation.
    #[inline]
    pub async fn request_network_key_rotation(&mut self) -> Result<(), RouterAppError> {
        self.ensure_trust_center_initialized().await?;
        self.service_network_key_rotation(true)
    }

    #[inline]
    pub async fn run(&mut self) -> ! {
        if let Err(error) = self.initialize().await {
            self.coordinator.core.fatal(error);
        }
        loop {
            // Same outlining boundary as `RouterCore::run`: the inlined
            // `step_joined` body would otherwise be re-emitted at every
            // resume edge of this loop.
            if let Err(error) = await_out_of_line!(self.step()) {
                self.coordinator.core.fatal(error);
            }
        }
    }

    /// Advance a network-key rotation; start one when due, orphaned or
    /// `force_start`.
    fn service_network_key_rotation(&mut self, force_start: bool) -> Result<(), RouterAppError> {
        if self.trust_center.pending_network_key_activation().is_some() {
            let activated = self.trust_center.activate_pending_network_key(self.coordinator.node_mut().device_mut())?;
            if activated {
                self.coordinator.core.checkpoint_security()?;
            }
            let (device, replay_store) = self.coordinator.node_mut().device_and_security_store_mut();
            self.trust_center.complete_network_key_rotation(device, replay_store)?;
            return Ok(());
        }
        if self.trust_center.network_key_rotation().is_some() {
            return Ok(());
        }

        let due = self.trust_center.network_key_rotation_due(self.coordinator.node().device());
        let orphaned = self.trust_center.has_orphaned_network_key_preparation(self.coordinator.node().device());
        if !force_start && !due && !orphaned {
            return Ok(());
        }
        let method = self.coordinator.node().device().bdb().attributes().trust_center_network_key_update_method;
        let target_sequence =
            self.trust_center.prepare_network_key_rotation(self.coordinator.node_mut().device_mut())?;
        self.coordinator.core.checkpoint_security()?;
        self.coordinator.node_mut().tombstone_retired_network_key_replay_counters()?;
        if method == NetworkKeyUpdateMethod::Broadcast {
            let (device, store) = self.coordinator.node_mut().device_and_security_store_mut();
            if !device.begin_network_key_forwarding(store)? {
                return Err(trust_center_runtime::Error::NetworkKeyRotationNotPrepared.into());
            }
        }
        self.trust_center.commit_network_key_rotation(self.coordinator.node().device(), target_sequence, method)?;
        Ok(())
    }

    /// Drop from the security store the removal tombstones that a fresh
    /// association cleared ([`TrustCenterRuntime::pending_denied_clearance`]).
    fn service_trust_center_denied_clearances(&mut self) -> Result<(), RouterAppError> {
        while let Some(address) = self.trust_center.pending_denied_clearance() {
            let _: usize = self.coordinator.node_mut().retain_denied_devices(&|entry| entry.address != address)?;
            self.trust_center.complete_denied_clearance(&address);
        }
        Ok(())
    }

    /// Make the Trust Center's departure markers durable (after the
    /// revocations above, which drop the marker of an evicted device first)
    /// and drop the markers of devices it no longer keeps as departed.
    fn service_trust_center_departed_keys(&mut self) -> Result<(), RouterAppError> {
        while let Some(departed) = self.trust_center.pending_departed_key() {
            match self.coordinator.node_mut().commit_departed_key(departed) {
                Ok(()) => self.trust_center.complete_departed_key(departed),
                // The marker of the departure it evicts is still to be
                // tombstoned (a revocation was pending): it stays pending
                // until that revocation, at a later poll, made room.
                Err(node::Error::Persistence(security_store::Error::Full)) => break,
                Err(error) => return Err(error.into()),
            }
        }
        if self.trust_center.departed_keys_to_retire() {
            let trust_center = &self.trust_center;
            let _: usize = self
                .coordinator
                .node_mut()
                .retain_departed_keys(&|departed| trust_center.keeps_departed_key(departed))?;
            self.trust_center.complete_departed_key_retirement();
        }
        Ok(())
    }

    /// Retire the replay domains of revoked devices and of retired Trust Center
    /// link keys.
    fn service_trust_center_replay_retirements(&mut self) -> Result<(), RouterAppError> {
        while let Some(address) = self.trust_center.pending_device_replay_tombstone() {
            self.coordinator.node_mut().tombstone_replay_counters(ReplayCounterTombstone::Device(address))?;
            self.trust_center.complete_pending_device_revocation(self.coordinator.node_mut().device_mut(), address)?;
        }
        self.coordinator.node_mut().tombstone_retired_trust_center_link_key_replay_counters()?;
        self.service_trust_center_denied_clearances()?;
        self.service_trust_center_departed_keys()
    }

    /// Attach the product-owned durable Green Power Proxy Table store.
    #[cfg(feature = "green-power")]
    #[inline]
    pub fn set_green_power_store(&mut self, store: &'node mut dyn GpProxyStore) {
        self.coordinator.set_green_power_store(store);
    }

    /// Stage the durable removal of the current child `child_address` on
    /// the host's request (a `Mgmt_Leave_req` to the coordinator for one of
    /// its children, as zigpy sends to remove a device): the router core
    /// asks it to leave (NWK Leave request without rejoin, indirect for a
    /// sleepy child) and evicts it from the live and durable child table,
    /// also when it never answers (after the bounded attempts). `false` when
    /// it is not a current child, or its removal or departure is already
    /// staged.
    ///
    /// # Errors
    ///
    /// The child store's error, as a [`RouterAppError`].
    #[inline]
    pub fn stage_child_removal(&mut self, child_address: &[u8; 8]) -> Result<bool, RouterAppError> {
        let core = &mut self.coordinator.core;
        let staged = core.children.stage_removal(&mut core.node, *child_address)?;
        if staged {
            core.parts.diagnostics.record(DiagnosticEvent::ChildRemovalStaged { child_address: *child_address });
        }
        Ok(staged)
    }

    /// Stage the child removal the Trust Center requested.
    fn stage_pending_trust_center_child_removal(&mut self) -> Result<(), RouterAppError> {
        let Some(child_address) = self.trust_center.pending_local_child_removal(self.coordinator.node().device())
        else {
            return Ok(());
        };
        let core = &mut self.coordinator.core;
        if core.children.stage_removal(&mut core.node, child_address)? {
            core.parts.diagnostics.record(DiagnosticEvent::ChildRemovalStaged { child_address });
        }
        Ok(())
    }

    /// Run one finite step: bounded receive, child lifecycle, one runtime
    /// tick, then commit any network reset the stack requested.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does. With the Trust Center, also
    /// the error of clearing or initializing its durable state.
    #[inline]
    pub async fn step(&mut self) -> Result<StepEvents, RouterAppError> {
        let events = self.step_deferred_factory_reset().await?;
        self.complete_pending_factory_reset_and_recommission().await?;
        Ok(events)
    }

    /// Run one finite step while deferring any network reset requested by the
    /// stack until the composition root has completed its safety transaction.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does. With the Trust Center, also
    /// the error of clearing or initializing its durable state.
    #[inline]
    pub async fn step_deferred_factory_reset(&mut self) -> Result<StepEvents, RouterAppError> {
        // A failed TC/replay restore can leave the NWK coordinator running.
        // Retry the barrier before the core is allowed to receive or tick;
        // checking only after core.step() exposes a partially restored table.
        self.ensure_trust_center_initialized().await?;
        // Finish a failed revocation before another indication can replace
        // its pending replay tombstone.
        self.service_trust_center_replay_retirements()?;
        self.complete_pending_security_indication_durability().await?;
        let events = self.coordinator.core.step_deferred_factory_reset_mode::<true>().await?;
        // The originator of the step's one received frame, if NWK security
        // protected it: a new admission that sent it holds the network key,
        // also when a router relayed it.
        let secured_origin = self.coordinator.node_mut().device_mut().aps_mut().nwk_mut().take_secured_origin();
        if !self.coordinator.factory_reset_pending() {
            self.ensure_trust_center_initialized().await?;
            if let Some(origin) = secured_origin {
                self.trust_center.note_secured_origin(self.coordinator.node().device(), origin);
            }
            self.handle_security_events(&events).await?;
            self.service_trust_center_replay_retirements()?;
            self.trust_center.poll(self.coordinator.node_mut().device_mut()).await?;
            self.service_trust_center_replay_retirements()?;
            self.service_network_key_rotation(false)?;
            self.stage_pending_trust_center_child_removal()?;
        }
        Ok(events)
    }

    #[inline]
    pub const fn trust_center(&self) -> &TrustCenterRuntime<T> { &self.trust_center }

    #[inline]
    pub const fn trust_center_mut(&mut self) -> &mut TrustCenterRuntime<T> { &mut self.trust_center }

    /// Urgently factory-reset durable network state and schedule fresh
    /// commissioning before the next [`Self::step`].
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn urgent_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.coordinator.urgent_factory_reset_and_recommission().await?;
        self.trust_center.clear(self.coordinator.node_mut().device_mut())?;
        Ok(())
    }

    /// [`Self::urgent_factory_reset_and_recommission`] without transmitting
    /// the NWK Leave (a host-driven wipe before a restore or a new network).
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn urgent_local_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.coordinator.urgent_local_reset_and_recommission().await?;
        self.trust_center.clear(self.coordinator.node_mut().device_mut())?;
        Ok(())
    }
}

#[cfg(feature = "trust-center")]
impl<'node, M, S, P, C, T, St, Sv, D, O> TrustCenterCoordinatorApp<'node, M, S, P, C, T, St, Sv, D, O, NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    T: TrustCenterDeviceStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
{
    /// Construct with a statically selected non-default observer type `O`.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        trust_center_store: T,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed_with_aps_tables(node, children, NoApsTables, trust_center_store, policy, parts)
    }
}

#[cfg(feature = "trust-center")]
impl<'node, M, S, P, C, T, St, Sv, D>
    TrustCenterCoordinatorApp<'node, M, S, P, C, T, St, Sv, D, NoObserver, NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    T: TrustCenterDeviceStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
{
    /// Construct with the default observer.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        trust_center_store: T,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed(node, children, trust_center_store, policy, parts)
    }
}

#[cfg(feature = "trust-center")]
impl<'node, M, S, P, C, T, St, Sv, D, A> TrustCenterCoordinatorApp<'node, M, S, P, C, T, St, Sv, D, NoObserver, A>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    T: TrustCenterDeviceStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    A: ApsTableLifecycle<M, S, P, Router>,
{
    /// Construct with durable APS binding/group tables.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_with_aps_tables(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        trust_center_store: T,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed_with_aps_tables(node, children, aps_tables, trust_center_store, policy, parts)
    }

    /// [`Self::new_with_aps_tables`] directly into caller-provided storage
    /// (see [`Self::new_observed_with_aps_tables_into`]).
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature. `dst` then stays uninitialized.
    #[inline]
    pub fn new_with_aps_tables_into<'slot>(
        dst: &'slot mut MaybeUninit<Self>,
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        trust_center_store: T,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<&'slot mut Self, RouterAppError> {
        Self::new_observed_with_aps_tables_into(dst, node, children, aps_tables, trust_center_store, policy, parts)
    }
}

/// The lifecycle of [`DistributedRouterApp`].
#[cfg(feature = "router")]
type DistributedCore<'node, M, S, P, C, A, St, Sv, D, O> =
    RouterCore<'node, M, S, P, Router, PersistentChildren<C>, A, DistributedArchetype, St, Sv, D, O>;

/// Child-capable router that owns a distributed-security PAN.
///
/// The product must provision its certified distributed-security global link
/// key before initialization. This frontend can only resume or form a
/// distributed PAN; it cannot steer into a centralized network.
#[cfg(feature = "router")]
pub struct DistributedRouterApp<'node, M, S, P, C, St, Sv, D, O = NoObserver, A = NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
{
    /// The shared lifecycle.
    core: DistributedCore<'node, M, S, P, C, A, St, Sv, D, O>,
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D, O, A> DistributedRouterApp<'node, M, S, P, C, St, Sv, D, O, A>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
    A: ApsTableLifecycle<M, S, P, Router>,
{
    #[inline]
    pub const fn aps_tables(&self) -> &A { &self.core.aps_tables }

    #[inline]
    pub const fn aps_tables_mut(&mut self) -> &mut A { &mut self.core.aps_tables }

    /// Whether the node is factory-new after a Leave and waits for
    /// [`Self::request_commissioning`].
    #[inline]
    pub const fn awaiting_commissioning_request(&self) -> bool { self.core.awaiting_commissioning_request() }

    #[inline]
    pub const fn children(&self) -> &PersistentChildren<C> { &self.core.children }

    #[inline]
    pub const fn children_mut(&mut self) -> &mut PersistentChildren<C> { &mut self.core.children }

    /// Commit a pending factory reset, then schedule what follows it.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn complete_pending_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.complete_pending_factory_reset_and_recommission().await
    }

    #[inline]
    pub const fn factory_reset_pending(&self) -> bool { self.core.factory_reset_pending() }

    /// Initialize the lifecycle and run the first commissioning attempt.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt. A network reset the stack requested fails as in
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    #[inline]
    pub async fn initialize(&mut self) -> Result<(), RouterAppError> { self.core.initialize().await }

    /// Initialize without committing an automatically requested network reset;
    /// complete it with
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt.
    #[inline]
    pub async fn initialize_deferred_factory_reset(&mut self) -> Result<(), RouterAppError> {
        self.core.initialize_deferred_factory_reset().await
    }

    /// Construct with statically selected observer and APS-table store types.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed_with_aps_tables(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Ok(Self { core: RouterCore::new(node, children, aps_tables, policy, parts)? })
    }

    #[inline]
    pub const fn node(&self) -> &RouterNode<'node, M, S, P, Router> { &self.core.node }

    #[inline]
    pub const fn node_mut(&mut self) -> &mut RouterNode<'node, M, S, P, Router> { &mut self.core.node }

    #[inline]
    pub const fn parts(&self) -> &RouterParts<St, Sv, D> { &self.core.parts }

    #[inline]
    pub const fn parts_mut(&mut self) -> &mut RouterParts<St, Sv, D> { &mut self.core.parts }

    /// Explicitly request commissioning, normally from a button press.
    ///
    /// After a Leave without rejoin (or Trust Center Remove-Device) the node
    /// stays factory-new and performs no automatic network search until this
    /// is called. It also clears a running retry backoff so the next
    /// [`Self::step`] attempts immediately. Returns `false` while joined or
    /// while a factory reset is still pending.
    #[inline]
    pub fn request_commissioning(&mut self) -> bool { self.core.request_commissioning() }

    #[inline]
    pub async fn run(&mut self) -> ! { self.core.run().await }

    /// Attach the product-owned durable Green Power Proxy Table store.
    /// Required before [`Self::run`]/`step` when `green-power` is enabled.
    #[cfg(feature = "green-power")]
    #[inline]
    pub fn set_green_power_store(&mut self, store: &'node mut dyn GpProxyStore) { self.core.set_gp_store(store); }

    /// Run one finite step: bounded receive, child lifecycle, one runtime
    /// tick, then commit any network reset the stack requested.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step(&mut self) -> Result<StepEvents, RouterAppError> { self.core.step().await }

    /// Run one finite step while deferring any network reset requested by the
    /// stack until the composition root has completed its safety transaction.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step_deferred_factory_reset(&mut self) -> Result<StepEvents, RouterAppError> {
        self.core.step_deferred_factory_reset().await
    }

    /// Urgently clear durable network, child, and APS state, then schedule
    /// fresh distributed formation.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn urgent_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.urgent_factory_reset_and_recommission().await
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D, O> DistributedRouterApp<'node, M, S, P, C, St, Sv, D, O, NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
{
    /// Construct with a statically selected non-default observer type `O`.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed_with_aps_tables(node, children, NoApsTables, policy, parts)
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D> DistributedRouterApp<'node, M, S, P, C, St, Sv, D, NoObserver, NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
{
    /// Construct with the default observer.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed(node, children, policy, parts)
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D, A> DistributedRouterApp<'node, M, S, P, C, St, Sv, D, NoObserver, A>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    A: ApsTableLifecycle<M, S, P, Router>,
{
    /// Construct with durable APS binding/group tables.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_with_aps_tables(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed_with_aps_tables(node, children, aps_tables, policy, parts)
    }
}

/// The lifecycle of [`CoordinatorApp`].
#[cfg(feature = "router")]
type CoordinatorCore<'node, M, S, P, C, A, St, Sv, D, O> =
    RouterCore<'node, M, S, P, Router, PersistentChildren<C>, A, CoordinatorArchetype, St, Sv, D, O>;

/// Coordinator composition frontend over the parent runtime role.
#[cfg(feature = "router")]
pub struct CoordinatorApp<'node, M, S, P, C, St, Sv, D, O = NoObserver, A = NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
{
    /// The shared lifecycle.
    core: CoordinatorCore<'node, M, S, P, C, A, St, Sv, D, O>,
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D, O, A> CoordinatorApp<'node, M, S, P, C, St, Sv, D, O, A>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
    A: ApsTableLifecycle<M, S, P, Router>,
{
    #[inline]
    pub const fn aps_tables(&self) -> &A { &self.core.aps_tables }

    #[inline]
    pub const fn aps_tables_mut(&mut self) -> &mut A { &mut self.core.aps_tables }

    /// Whether the node is factory-new after a Leave and waits for
    /// [`Self::request_commissioning`].
    #[inline]
    pub const fn awaiting_commissioning_request(&self) -> bool { self.core.awaiting_commissioning_request() }

    #[inline]
    pub const fn children(&self) -> &PersistentChildren<C> { &self.core.children }

    #[inline]
    pub const fn children_mut(&mut self) -> &mut PersistentChildren<C> { &mut self.core.children }

    /// Clear the live and durable Proxy Table on the host's request (EZSP
    /// `gpClearProxyTable`). An already empty table is not rewritten.
    ///
    /// # Errors
    ///
    /// [`RouterAppError::GreenPowerStoreMissing`] without a GP store, and the
    /// store's error when the empty table cannot be stored.
    #[cfg(feature = "green-power")]
    #[inline]
    pub fn clear_gp_proxy_table(&mut self) -> Result<(), RouterAppError> { self.core.clear_gp_proxy_table() }

    /// Commit a pending factory reset, then schedule what follows it.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn complete_pending_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.complete_pending_factory_reset_and_recommission().await
    }

    #[inline]
    pub const fn factory_reset_pending(&self) -> bool { self.core.factory_reset_pending() }

    /// Initialize the lifecycle and run the first commissioning attempt.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt. A network reset the stack requested fails as in
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    #[inline]
    pub async fn initialize(&mut self) -> Result<(), RouterAppError> { self.core.initialize().await }

    /// Initialize without committing an automatically requested network reset;
    /// complete it with
    /// [`Self::complete_pending_factory_reset_and_recommission`].
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::AlreadyInitialized`] on a second call, and
    /// the error of loading the security state, of clearing stale tables, of
    /// configuring default reporting or of persisting the first commissioning
    /// attempt.
    #[inline]
    pub async fn initialize_deferred_factory_reset(&mut self) -> Result<(), RouterAppError> {
        self.core.initialize_deferred_factory_reset().await
    }

    /// Construct with a statically selected non-default observer type `O`.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed_with_aps_tables(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Ok(Self { core: RouterCore::new(node, children, aps_tables, policy, parts)? })
    }

    #[inline]
    pub const fn node(&self) -> &RouterNode<'node, M, S, P, Router> { &self.core.node }

    #[inline]
    pub const fn node_mut(&mut self) -> &mut RouterNode<'node, M, S, P, Router> { &mut self.core.node }

    #[inline]
    pub const fn parts(&self) -> &RouterParts<St, Sv, D> { &self.core.parts }

    #[inline]
    pub const fn parts_mut(&mut self) -> &mut RouterParts<St, Sv, D> { &mut self.core.parts }

    /// Explicitly request commissioning, normally from a button press.
    ///
    /// After a Leave without rejoin (or Trust Center Remove-Device) the node
    /// stays factory-new and performs no automatic network search until this
    /// is called. It also clears a running retry backoff so the next
    /// [`Self::step`] attempts immediately. Returns `false` while joined or
    /// while a factory reset is still pending.
    #[inline]
    pub fn request_commissioning(&mut self) -> bool { self.core.request_commissioning() }

    #[inline]
    pub async fn run(&mut self) -> ! { self.core.run().await }

    /// Attach the product-owned durable Green Power Proxy Table store.
    /// Required before [`Self::run`]/`step` when `green-power` is enabled.
    #[cfg(feature = "green-power")]
    #[inline]
    pub fn set_green_power_store(&mut self, store: &'node mut dyn GpProxyStore) { self.core.set_gp_store(store); }

    /// Run one finite step: bounded receive, child lifecycle, one runtime
    /// tick, then commit any network reset the stack requested.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step(&mut self) -> Result<StepEvents, RouterAppError> { self.core.step().await }

    /// Run one finite step while deferring any network reset requested by the
    /// stack until the composition root has completed its safety transaction.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::NotInitialized`] before initialization, and
    /// any MAC, persistence or runtime error of the step. The composition root
    /// treats it as fatal, as [`Self::run`] does.
    #[inline]
    pub async fn step_deferred_factory_reset(&mut self) -> Result<StepEvents, RouterAppError> {
        self.core.step_deferred_factory_reset().await
    }

    /// Urgently factory-reset durable network state and schedule fresh
    /// commissioning before the next [`Self::step`].
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn urgent_factory_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.urgent_factory_reset_and_recommission().await
    }

    /// The same reset without transmitting the NWK Leave: a host wipes the
    /// coordinator before a restore or a new network, and the routers of
    /// the current network must not drop it.
    ///
    /// # Errors
    ///
    /// Returns the error of the network reset (the security journal, child,
    /// APS or Trust Center table); the reset then stays pending.
    #[inline]
    pub async fn urgent_local_reset_and_recommission(&mut self) -> Result<(), RouterAppError> {
        self.core.urgent_local_reset_and_recommission().await
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D, O> CoordinatorApp<'node, M, S, P, C, St, Sv, D, O, NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
{
    /// Construct with a statically selected non-default observer type `O`.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_observed(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed_with_aps_tables(node, children, NoApsTables, policy, parts)
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D> CoordinatorApp<'node, M, S, P, C, St, Sv, D, NoObserver, NoApsTables>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
{
    /// Construct with the default observer.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed(node, children, policy, parts)
    }
}

#[cfg(feature = "router")]
impl<'node, M, S, P, C, St, Sv, D, A> CoordinatorApp<'node, M, S, P, C, St, Sv, D, NoObserver, A>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    A: ApsTableLifecycle<M, S, P, Router>,
{
    /// Construct with durable APS binding/group tables.
    ///
    /// # Errors
    ///
    /// Returns [`RouterAppError::InvalidPolicy`] for an invalid policy or a
    /// zero watchdog window, [`RouterAppError::NotAlwaysOnDevice`] for a sleepy
    /// or receiver-off node, [`RouterAppError::WrongDeviceType`] for a node of
    /// another device type, and
    /// [`RouterAppError::ApplicationLinkKeyInstallationUnavailable`] for
    /// durable APS tables without the `application-link-key-installation`
    /// feature.
    #[inline]
    pub fn new_with_aps_tables(
        node: RouterNode<'node, M, S, P, Router>,
        children: PersistentChildren<C>,
        aps_tables: A,
        policy: &'static RouterPolicy,
        parts: RouterParts<St, Sv, D>,
    ) -> Result<Self, RouterAppError> {
        Self::new_observed_with_aps_tables(node, children, aps_tables, policy, parts)
    }
}

// Declared last: inserting code above shifts the panic-location line numbers
// of every image built from this crate.
#[cfg(feature = "trust-center")]
impl<M, S, P, C, T, St, Sv, D, O, A> TrustCenterCoordinatorApp<'_, M, S, P, C, T, St, Sv, D, O, A>
where
    M: ParentMacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    C: ChildTableStore,
    T: TrustCenterDeviceStore,
    St: StatusSink,
    Sv: Supervisor,
    D: Diagnostics,
    O: RouterObserver<M, Router>,
    A: ApsTableLifecycle<M, S, P, Router>,
{
    /// Allow [`Self::initialize`] again after a completed wipe
    /// ([`Self::urgent_factory_reset_and_recommission`]) without a reboot,
    /// so a network co-processor can form or install the next network in
    /// the same session. Refused (`false`) while joined or while a reset is
    /// still pending.
    #[inline]
    pub const fn rearm_initialize(&mut self) -> bool {
        let core = &mut self.coordinator.core;
        if core.node.device().is_joined() || core.pending_factory_reset.is_some() {
            return false;
        }
        core.initialized = false;
        true
    }

    /// The Trust Center runtime and the coordinator device at once (for
    /// runtime calls that take the device, such as counter floors).
    #[inline]
    pub const fn trust_center_and_device_mut(&mut self) -> (&mut TrustCenterRuntime<T>, &mut ZigbeeDevice<M, Router>) {
        (&mut self.trust_center, self.coordinator.node_mut().device_mut())
    }
}
