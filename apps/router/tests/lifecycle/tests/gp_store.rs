//! With `green-power`, every routing frontend requires a durable GP Proxy
//! Table store: each test app gets its own leaked RAM store.

use super::WithTestGpStore;
use router_app::{ApsTableLifecycle, Diagnostics, RouterObserver, StatusSink, Supervisor};
use zigbee_mac::{MacDriver, ParentMacDriver};
#[cfg(feature = "trust-center")]
use zigbee_runtime::trust_center_store::TrustCenterDeviceStore;
use zigbee_runtime::{
    child_store::ChildTableStore,
    gp_store::RamGpProxyStore,
    profile::ApplicationProfile,
    role::{RelayRouter, Router},
    security_store::SecurityStateStore,
};

/// `WithTestGpStore` for the frontend `$app` with the generic parameters
/// `$generic` and their bounds.
macro_rules! impl_with_test_gp_store {
    ($app:ident < $($generic:ident),* > where $($bounds:tt)*) => {
        impl<'app, $($generic),*> WithTestGpStore for router_app::$app<'app, $($generic),*>
        where
            $($bounds)*
        {
            fn with_test_gp_store(mut self) -> Self {
                self.set_green_power_store(leaked_gp_store());
                self
            }
        }
    };
}

impl_with_test_gp_store!(RelayRouterApp<M, S, P, St, Sv, D, O> where
    M: MacDriver, S: SecurityStateStore, P: ApplicationProfile, St: StatusSink,
    Sv: Supervisor, D: Diagnostics, O: RouterObserver<M, RelayRouter>,);
impl_with_test_gp_store!(ParentRouterApp<M, S, P, C, St, Sv, D, O, A> where
    M: ParentMacDriver, S: SecurityStateStore, P: ApplicationProfile, C: ChildTableStore,
    St: StatusSink, Sv: Supervisor, D: Diagnostics, O: RouterObserver<M, Router>,
    A: ApsTableLifecycle<M, S, P, Router>,);
impl_with_test_gp_store!(DistributedRouterApp<M, S, P, C, St, Sv, D, O, A> where
    M: ParentMacDriver, S: SecurityStateStore, P: ApplicationProfile, C: ChildTableStore,
    St: StatusSink, Sv: Supervisor, D: Diagnostics, O: RouterObserver<M, Router>,
    A: ApsTableLifecycle<M, S, P, Router>,);
impl_with_test_gp_store!(CoordinatorApp<M, S, P, C, St, Sv, D, O, A> where
    M: ParentMacDriver, S: SecurityStateStore, P: ApplicationProfile, C: ChildTableStore,
    St: StatusSink, Sv: Supervisor, D: Diagnostics, O: RouterObserver<M, Router>,
    A: ApsTableLifecycle<M, S, P, Router>,);
#[cfg(feature = "trust-center")]
impl_with_test_gp_store!(TrustCenterCoordinatorApp<M, S, P, C, T, St, Sv, D, O, A> where
    M: ParentMacDriver, S: SecurityStateStore, P: ApplicationProfile, C: ChildTableStore,
    T: TrustCenterDeviceStore, St: StatusSink, Sv: Supervisor, D: Diagnostics,
    O: RouterObserver<M, Router>, A: ApsTableLifecycle<M, S, P, Router>,);

/// A RAM Proxy Table store that lives for the rest of the test run.
pub(super) fn leaked_gp_store() -> &'static mut RamGpProxyStore { Box::leak(Box::new(RamGpProxyStore::new())) }
