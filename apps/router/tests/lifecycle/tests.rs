//! The lifecycle tests of the always-on End Device, relay, parent,
//! distributed, coordinator and Trust Center frontends.

#[cfg(feature = "green-power")] mod gp_store;
#[cfg(feature = "trust-center")]
mod key_power_cuts;

use alloc::rc::Rc;
#[cfg(feature = "trust-center")]
use core::mem::MaybeUninit;
use core::{
    cell::{Cell, RefCell},
    future::Future,
    mem::{size_of, take},
    pin::pin,
    task::{Context, Poll, Waker},
};
#[cfg(all(feature = "green-power", feature = "trust-center"))]
use gp_store::leaked_gp_store;
use router_app::{
    AlwaysOnEndDeviceApp,
    CoordinatorApp,
    DiagnosticEvent,
    Diagnostics,
    DistributedRouterApp,
    NoChildren,
    NoDiagnostics,
    NoObserver,
    NoStatus,
    NodeArchetype,
    ParentRouterApp,
    PersistentApsTables,
    PersistentChildren,
    RelayRouterApp,
    RouterAppError,
    RouterObserver,
    RouterParts,
    RouterPolicy,
    RouterStatus,
    StatusSink,
    StepEvents,
    Supervisor,
};
#[cfg(feature = "trust-center")]
use router_app::{NoApsTables, TrustCenterCoordinatorApp};
use std::{
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
};
#[cfg(feature = "trust-center")]
use zigbee_aps::apsme::ApsUpdateDeviceStatus;
use zigbee_aps::{
    ApsStatus,
    PROFILE_HOME_AUTOMATION,
    apsme,
    binding,
    frames::{ApsCommandId, ApsDeliveryMode, ApsFrameControl, ApsFrameType, ApsHeader},
    group,
    security::{
        self,
        ApsKeyOrigin,
        ApsKeyType,
        ApsLinkKeyEntry,
        ApsReplayCounter,
        ApsSecurityHeader,
        DISTRIBUTED_SECURITY_TEST_LINK_KEY,
        KEY_ID_DATA_KEY,
        KEY_ID_KEY_LOAD,
        KEY_ID_KEY_TRANSPORT,
        SEC_LEVEL_ENC_MIC_32,
        derive_key_load_key,
        derive_key_transport_key,
    },
};
use zigbee_mac::{
    EdValue,
    MacCommandEvent,
    MacDriver,
    PlatformServices as _,
    mock,
    primitives::{
        AssociationStatus,
        MacFrame,
        McpsDataIndication,
        MlmeAssociateConfirm,
        MlmeDataRequestIndication,
        PanDescriptor,
        SuperframeSpec,
        ZigbeeBeaconPayload,
    },
};
#[cfg(feature = "trust-center")]
use zigbee_nwk::security::NwkReplayCounter;
use zigbee_nwk::{
    DeviceType,
    IndirectFrameKind,
    frames::{LeaveCommand, NetworkStatusCommand, NwkCommandId, NwkFrameControl, NwkFrameType, NwkHeader},
    security::{self as nwk_security, NwkSecurityHeader},
};
#[cfg(feature = "trust-center")]
use zigbee_runtime::trust_center_runtime;
#[cfg(feature = "trust-center")]
use zigbee_runtime::trust_center_store::{
    self,
    NetworkKeyRotationPhase,
    PersistentTrustCenterState,
    RamTrustCenterDeviceStore,
    TrustCenterDeviceStore,
};
use zigbee_runtime::{
    ClusterRef,
    UserAction,
    ZigbeeDevice,
    aps_table_store::{self, ApsTableStore, PersistentApsTables as ApsTableSnapshot},
    binding_persistence,
    builder,
    child_store::{self, ChildTableStore, PersistentChild, PersistentChildTable},
    event_loop::{StackEvent, StartError, TickResult},
    node,
    power,
    profile::{self, Application as _, ApplicationClusters, ExpectedReportClusters, RangeExtender},
    role::{self, EndDevice, RelayRouter, Router},
    security_store::{
        self,
        DeniedDevice,
        DepartedKey,
        PersistentReplayCounter,
        PersistentSecurityState,
        RamSecurityStateStore,
        ReplayCounterTombstone,
        SecurityStateStore,
    },
};
use zigbee_types::{ChannelMask, MacAddress, PanId, ShortAddress};
use zigbee_zcl::{
    ClusterDirection,
    ClusterId,
    CommandId,
    DeviceId,
    clusters::{
        basic::CMD_RESET_TO_FACTORY_DEFAULTS,
        groups::{self, CMD_ADD_GROUP, CMD_REMOVE_GROUP},
    },
    frame,
};

/// The radio channel of the test network.
const CHANNEL: u8 = 15;
/// The coordinator's (and Trust Center's) IEEE address.
const COORDINATOR_IEEE: [u8; 8] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x00, 0x01];
/// The extended PAN identifier of the test network.
const EXTENDED_PAN_ID: [u8; 8] = [0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE];
/// The IEEE address of the node under test.
const LOCAL_IEEE: [u8; 8] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
/// The network key of the test network.
const NETWORK_KEY: [u8; 16] = [0x42; 16];
/// A neighbouring router that is not this router's parent.
const OTHER_ROUTER: ShortAddress = ShortAddress::new(0x5555);
/// The IEEE address of [`OTHER_ROUTER`].
const OTHER_ROUTER_IEEE: [u8; 8] = [0x02, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55];
/// The PAN identifier of the test network.
const PAN_ID: u16 = 0x1A62;
/// The short address of the commissioned node under test.
const SHORT_ADDRESS: u16 = 0x3344;

/// Fast commissioning retries (40 ms, at most 80 ms).
static FAST_RETRY_POLICY: RouterPolicy = RouterPolicy {
    max_receive_slice_us:        20_000,
    join_retry_initial_ms:       40,
    join_retry_max_ms:           80,
    secure_rejoin_failure_limit: 3,
};

/// Unlimited secured rejoins with a 20 s backoff cap.
static NEVER_RESET_POLICY: RouterPolicy = RouterPolicy {
    max_receive_slice_us:        1_000_000,
    join_retry_initial_ms:       5_000,
    join_retry_max_ms:           20_000,
    secure_rejoin_failure_limit: 0,
};

/// The order in which the parent restores its children and first receives.
static PARENT_ORDER: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// Never gives up a secured rejoin within any test horizon, independently of
/// the default give-up limit of the policy under test.
static PATIENT_REJOIN_POLICY: RouterPolicy = RouterPolicy {
    max_receive_slice_us:        20_000,
    join_retry_initial_ms:       5_000,
    join_retry_max_ms:           60_000,
    secure_rejoin_failure_limit: u8::MAX,
};

/// The default policy of the tests: 20 ms receive slices.
static POLICY: RouterPolicy = RouterPolicy {
    max_receive_slice_us:        20_000,
    join_retry_initial_ms:       5_000,
    join_retry_max_ms:           60_000,
    secure_rejoin_failure_limit: 3,
};

/// Gives up a secured rejoin after two failures.
static REJOIN_POLICY: RouterPolicy = RouterPolicy {
    max_receive_slice_us:        1_000_000,
    join_retry_initial_ms:       5_000,
    join_retry_max_ms:           60_000,
    secure_rejoin_failure_limit: 2,
};

/// The commissioning attempts, network-ready and receive hooks of the relay.
static RELAY_OBSERVER_COUNTS: Mutex<(u32, u32, u32)> = Mutex::new((0, 0, 0));

/// 200 ms receive slices, which a runtime `RunAgain` must shorten.
static RUN_AGAIN_POLICY: RouterPolicy = RouterPolicy {
    max_receive_slice_us:        200_000,
    join_retry_initial_ms:       5_000,
    join_retry_max_ms:           60_000,
    secure_rejoin_failure_limit: 3,
};

/// The order of an urgent factory reset's journal and observer steps.
static URGENT_RESET_ORDER: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// A Trust Center store that, while armed, makes the security store fail
/// its replay visits as soon as the Trust Center restore starts.
#[cfg(feature = "trust-center")]
struct ArmReplayFailure {
    /// Whether loading arms the replay failure.
    armed: bool,
    /// The replay failure flag shared with the security store.
    fail:  Rc<Cell<bool>>,
    /// The backing store.
    inner: FaultTrustCenterStore,
}

#[cfg(feature = "trust-center")]
impl TrustCenterDeviceStore for ArmReplayFailure {
    fn clear(&mut self) -> Result<(), trust_center_store::Error> { self.inner.clear() }

    fn compact(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
        self.store(state)
    }

    fn load(&mut self) -> Result<Option<PersistentTrustCenterState>, trust_center_store::Error> {
        let mut state = PersistentTrustCenterState::new([0; 8]);
        Ok(self.load_into(&mut state)?.then_some(state))
    }

    fn load_into(&mut self, state: &mut PersistentTrustCenterState) -> Result<bool, trust_center_store::Error> {
        if self.armed {
            self.fail.set(true);
        }
        self.inner.load_into(state)
    }

    fn pre_erase_step(&mut self) -> Result<bool, trust_center_store::Error> { Ok(false) }

    fn store(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
        self.inner.store(state)
    }

    fn wants_compaction(&self) -> bool { false }
}

/// A Trust Center coordinator of the tests with a counting child store.
#[cfg(feature = "trust-center")]
type CountingTrustCenterApp<'app, S, T> = TrustCenterCoordinatorApp<
    'app,
    mock::Mac,
    S,
    TestProfile,
    CountingChildStore,
    T,
    NoStatus,
    TestSupervisor,
    NoDiagnostics,
>;

/// A child table store that counts its loads and stores.
#[derive(Debug, Default)]
struct CountingChildStore {
    /// The number of loads.
    loads:  u32,
    /// The number of stores.
    stores: u32,
    /// The stored table.
    table:  Option<PersistentChildTable>,
}

impl CountingChildStore {
    /// A store that holds `table`.
    const fn with_table(table: PersistentChildTable) -> Self { Self { loads: 0, stores: 0, table: Some(table) } }
}

impl ChildTableStore for CountingChildStore {
    fn load(&mut self) -> Result<Option<PersistentChildTable>, child_store::Error> {
        self.loads = self.loads.wrapping_add(1);
        Ok(self.table.clone())
    }

    fn pre_erase_step(&mut self) -> Result<bool, child_store::Error> { Ok(false) }

    fn store(&mut self, table: &PersistentChildTable) -> Result<(), child_store::Error> {
        self.stores = self.stores.wrapping_add(1);
        self.table = Some(table.clone());
        Ok(())
    }
}

/// A RAM APS table store whose next store can be made to fail.
#[derive(Debug, Default)]
struct FailingApsStore {
    /// Fail the next store.
    fail_next_store: bool,
    /// The backing store.
    inner:           aps_table_store::Ram,
}

impl ApsTableStore for FailingApsStore {
    fn load(&mut self) -> Result<Option<ApsTableSnapshot>, aps_table_store::Error> { self.inner.load() }

    fn load_into(&mut self, tables: &mut ApsTableSnapshot) -> Result<bool, aps_table_store::Error> {
        let Some(loaded) = self.load()? else {
            return Ok(false);
        };
        *tables = loaded;
        Ok(true)
    }

    fn store(&mut self, tables: &ApsTableSnapshot) -> Result<(), aps_table_store::Error> {
        if self.fail_next_store {
            self.fail_next_store = false;
            return Err(aps_table_store::Error::Hardware);
        }
        self.inner.store(tables)
    }

    fn stored_is_nonempty(&mut self) -> Result<bool, aps_table_store::Error> {
        Ok(self.load()?.is_some_and(|tables| !tables.is_empty()))
    }
}

/// A RAM security store whose next APS replay floor, departure marker or
/// tombstone, or every replay visit while armed, can be made to fail.
#[derive(Default)]
struct FailingApsReplayStore {
    /// The departure markers committed.
    departed_commits:     usize,
    /// Fail the next APS replay floor commit.
    fail_next_aps_replay: bool,
    /// Fail the next departure marker commit.
    fail_next_departed:   bool,
    /// Fail the next tombstone.
    fail_next_tombstone:  bool,
    /// Fail every replay visit while set.
    fail_replay_visit:    Option<Rc<Cell<bool>>>,
    /// The backing store.
    inner:                RamSecurityStateStore,
}

impl SecurityStateStore for FailingApsReplayStore {
    fn commit_denied_device(&mut self, denied: DeniedDevice) -> Result<(), security_store::Error> {
        self.inner.commit_denied_device(denied)
    }

    fn commit_departed_key(&mut self, departed: DepartedKey) -> Result<(), security_store::Error> {
        if self.fail_next_departed {
            self.fail_next_departed = false;
            return Err(security_store::Error::Hardware);
        }
        self.inner.commit_departed_key(departed)?;
        self.departed_commits = self.departed_commits.strict_add(1);
        Ok(())
    }

    fn commit_replay_counter(&mut self, replay: PersistentReplayCounter) -> Result<(), security_store::Error> {
        if self.fail_next_aps_replay && matches!(replay, PersistentReplayCounter::Aps(_)) {
            self.fail_next_aps_replay = false;
            return Err(security_store::Error::Hardware);
        }
        self.inner.commit_replay_counter(replay)
    }

    fn load(&mut self) -> Result<Option<PersistentSecurityState>, security_store::Error> { self.inner.load() }

    fn retain_denied_devices(&mut self, retain: &dyn Fn(DeniedDevice) -> bool) -> Result<usize, security_store::Error> {
        self.inner.retain_denied_devices(retain)
    }

    fn retain_departed_keys(&mut self, retain: &dyn Fn(DepartedKey) -> bool) -> Result<usize, security_store::Error> {
        self.inner.retain_departed_keys(retain)
    }

    fn retain_replay_counters(
        &mut self,
        retain: &dyn Fn(PersistentReplayCounter) -> bool,
    ) -> Result<usize, security_store::Error> {
        retain_through_tombstones(self, retain)
    }

    fn store(&mut self, state: &PersistentSecurityState) -> Result<(), security_store::Error> {
        self.inner.store(state)
    }

    fn tombstone_replay_counters(&mut self, tombstone: ReplayCounterTombstone) -> Result<(), security_store::Error> {
        if self.fail_next_tombstone {
            self.fail_next_tombstone = false;
            return Err(security_store::Error::Hardware);
        }
        self.inner.tombstone_replay_counters(tombstone)
    }

    fn visit_denied_devices(&mut self, visitor: &mut dyn FnMut(DeniedDevice)) -> Result<(), security_store::Error> {
        self.inner.visit_denied_devices(visitor)
    }

    fn visit_departed_keys(&mut self, visitor: &mut dyn FnMut(DepartedKey)) -> Result<(), security_store::Error> {
        self.inner.visit_departed_keys(visitor)
    }

    fn visit_replay_counters(
        &mut self,
        visitor: &mut dyn FnMut(PersistentReplayCounter),
    ) -> Result<(), security_store::Error> {
        if self.fail_replay_visit.as_ref().is_some_and(|fail| fail.get()) {
            return Err(security_store::Error::Hardware);
        }
        self.inner.visit_replay_counters(visitor)
    }
}

/// A child table store shared between reboots whose stores can be made to
/// fail.
#[derive(Debug, Clone, Default)]
struct FaultChildStore {
    /// The shared state.
    state: Rc<RefCell<FaultChildStoreState>>,
}

impl FaultChildStore {
    /// Fail the next store.
    fn fail_next_store(&self) { self.state.borrow_mut().fail_next_store = true; }

    /// Fail the store after the next `successful_stores_before_failure` ones.
    #[cfg(feature = "trust-center")]
    fn fail_store_after(&self, successful_stores_before_failure: u32) {
        let mut state = self.state.borrow_mut();
        state.fail_store_attempt =
            Some(state.store_attempts.wrapping_add(successful_stores_before_failure).wrapping_add(1));
    }

    /// The number of store attempts.
    fn store_attempts(&self) -> u32 { self.state.borrow().store_attempts }

    /// The number of successful stores.
    fn successful_stores(&self) -> u32 { self.state.borrow().successful_stores }

    /// The stored table.
    fn table(&self) -> Option<PersistentChildTable> { self.state.borrow().table.clone() }

    /// A store that holds `table`.
    fn with_table(table: PersistentChildTable) -> Self {
        Self { state: Rc::new(RefCell::new(FaultChildStoreState { table: Some(table), ..Default::default() })) }
    }
}

impl ChildTableStore for FaultChildStore {
    fn load(&mut self) -> Result<Option<PersistentChildTable>, child_store::Error> {
        Ok(self.state.borrow().table.clone())
    }

    fn pre_erase_step(&mut self) -> Result<bool, child_store::Error> { Ok(false) }

    fn store(&mut self, table: &PersistentChildTable) -> Result<(), child_store::Error> {
        let mut state = self.state.borrow_mut();
        state.store_attempts = state.store_attempts.wrapping_add(1);
        if state.fail_next_store || state.fail_store_attempt == Some(state.store_attempts) {
            state.fail_next_store = false;
            state.fail_store_attempt = None;
            return Err(child_store::Error::Hardware);
        }
        state.successful_stores = state.successful_stores.wrapping_add(1);
        state.table = Some(table.clone());
        Ok(())
    }
}

/// The state a [`FaultChildStore`] shares between its clones.
#[derive(Debug, Default)]
struct FaultChildStoreState {
    /// Fail the next store.
    fail_next_store:    bool,
    /// Fail the store attempt with this number.
    fail_store_attempt: Option<u32>,
    /// The number of store attempts.
    store_attempts:     u32,
    /// The number of successful stores.
    successful_stores:  u32,
    /// The stored table.
    table:              Option<PersistentChildTable>,
}

/// A Trust Center store shared between reboots whose next store can be made
/// to fail.
#[cfg(feature = "trust-center")]
#[derive(Debug, Clone, Default)]
struct FaultTrustCenterStore {
    /// The shared state.
    state: Rc<RefCell<FaultTrustCenterStoreState>>,
}

#[cfg(feature = "trust-center")]
impl FaultTrustCenterStore {
    /// Fail the next store.
    fn fail_next_store(&self) { self.state.borrow_mut().fail_next_store = true; }

    /// The stored state.
    fn state(&self) -> Option<PersistentTrustCenterState> { self.state.borrow().state.clone() }

    /// The number of store attempts.
    fn store_attempts(&self) -> u32 { self.state.borrow().store_attempts }
}

#[cfg(feature = "trust-center")]
impl TrustCenterDeviceStore for FaultTrustCenterStore {
    fn clear(&mut self) -> Result<(), trust_center_store::Error> {
        self.state.borrow_mut().state = None;
        Ok(())
    }

    fn compact(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
        self.store(state)
    }

    fn load(&mut self) -> Result<Option<PersistentTrustCenterState>, trust_center_store::Error> {
        let mut state = PersistentTrustCenterState::new([0; 8]);
        Ok(self.load_into(&mut state)?.then_some(state))
    }

    fn load_into(&mut self, state: &mut PersistentTrustCenterState) -> Result<bool, trust_center_store::Error> {
        Ok(self.state.borrow().state.as_ref().is_some_and(|stored| {
            state.copy_from(stored);
            true
        }))
    }

    fn pre_erase_step(&mut self) -> Result<bool, trust_center_store::Error> { Ok(false) }

    fn store(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
        state.validate()?;
        let mut fault = self.state.borrow_mut();
        fault.store_attempts = fault.store_attempts.wrapping_add(1);
        if fault.fail_next_store {
            fault.fail_next_store = false;
            return Err(trust_center_store::Error::Hardware);
        }
        fault.state = Some(state.clone());
        Ok(())
    }

    fn wants_compaction(&self) -> bool { false }
}

/// The state a [`FaultTrustCenterStore`] shares between its clones.
#[cfg(feature = "trust-center")]
#[derive(Debug, Default)]
struct FaultTrustCenterStoreState {
    /// Fail the next store.
    fail_next_store: bool,
    /// The stored state.
    state:           Option<PersistentTrustCenterState>,
    /// The number of store attempts.
    store_attempts:  u32,
}

/// The parent router of the Groups persistence test.
type GroupsApp<'app> = ParentRouterApp<
    'app,
    mock::Mac,
    RamSecurityStateStore,
    profile::Device<GroupsRangeExtender>,
    CountingChildStore,
    NoStatus,
    TestSupervisor,
    NoDiagnostics,
    NoObserver,
    PersistentApsTables<aps_table_store::Ram>,
>;

/// Range extender plus a Groups server: the minimal endpoint on which a
/// remote ZCL Groups command can reach the runtime's APS group-table bridge.
#[derive(Default)]
struct GroupsRangeExtender {
    /// The Groups server.
    groups: groups::Server,
}

impl profile::Component for GroupsRangeExtender {
    fn collect_clusters<'cluster>(
        &'cluster mut self,
        endpoint: u8,
        clusters: &mut ApplicationClusters<'cluster>,
    ) -> Result<(), profile::Error> {
        clusters
            .push(ClusterRef { endpoint, cluster: &mut self.groups })
            .map_err(|_full| profile::Error::TooManyClusters)
    }

    fn configure_default_reporting<M, R>(
        &self,
        _endpoint: u8,
        _device: &mut ZigbeeDevice<M, R>,
    ) -> Result<(), profile::Error>
    where
        M: MacDriver,
        R: role::Device,
    {
        Ok(())
    }

    fn configure_endpoint(&self, endpoint: builder::Endpoint) -> builder::Endpoint {
        RangeExtender::new().configure_endpoint(endpoint).cluster_server(ClusterId::GROUPS)
    }

    fn expected_report_cluster_ids(&self, _out: &mut ExpectedReportClusters) {}

    fn expected_report_clusters(&self) -> usize {
        let mut ids = ExpectedReportClusters::new();
        self.expected_report_cluster_ids(&mut ids);
        ids.len()
    }
}

/// A child table store that records its restore in [`PARENT_ORDER`].
#[derive(Debug)]
struct OrderedChildStore {
    /// The backing store.
    inner: CountingChildStore,
}

impl ChildTableStore for OrderedChildStore {
    fn load(&mut self) -> Result<Option<PersistentChildTable>, child_store::Error> {
        record(&PARENT_ORDER, "restore");
        self.inner.load()
    }

    fn pre_erase_step(&mut self) -> Result<bool, child_store::Error> { Ok(false) }

    fn store(&mut self, table: &PersistentChildTable) -> Result<(), child_store::Error> { self.inner.store(table) }
}

/// A child table store that records its clear in [`URGENT_RESET_ORDER`].
#[derive(Debug, Default)]
struct OrderedResetChildStore {
    /// The stored table.
    table: Option<PersistentChildTable>,
}

impl ChildTableStore for OrderedResetChildStore {
    fn load(&mut self) -> Result<Option<PersistentChildTable>, child_store::Error> { Ok(self.table.clone()) }

    fn pre_erase_step(&mut self) -> Result<bool, child_store::Error> { Ok(false) }

    fn store(&mut self, table: &PersistentChildTable) -> Result<(), child_store::Error> {
        if table.is_empty() {
            record(&URGENT_RESET_ORDER, "child-clear");
        }
        self.table = Some(table.clone());
        Ok(())
    }
}

/// A snapshot-only security store that records its factory-new commit in
/// [`URGENT_RESET_ORDER`].
#[derive(Debug, Default)]
struct OrderedResetSecurityStore {
    /// The stored snapshot.
    state: Option<PersistentSecurityState>,
}

impl SecurityStateStore for OrderedResetSecurityStore {
    fn commit_denied_device(&mut self, _denied: DeniedDevice) -> Result<(), security_store::Error> {
        // Snapshot-only, as the trait's own default.
        Err(security_store::Error::Hardware)
    }

    fn commit_departed_key(&mut self, _departed: DepartedKey) -> Result<(), security_store::Error> {
        // Snapshot-only, as the trait's own default.
        Ok(())
    }

    fn commit_replay_counter(&mut self, _replay: PersistentReplayCounter) -> Result<(), security_store::Error> {
        // Snapshot-only, as the trait's own default.
        Err(security_store::Error::Hardware)
    }

    fn load(&mut self) -> Result<Option<PersistentSecurityState>, security_store::Error> { Ok(self.state) }

    fn retain_denied_devices(
        &mut self,
        _retain: &dyn Fn(DeniedDevice) -> bool,
    ) -> Result<usize, security_store::Error> {
        Ok(0)
    }

    fn retain_departed_keys(&mut self, _retain: &dyn Fn(DepartedKey) -> bool) -> Result<usize, security_store::Error> {
        Ok(0)
    }

    fn retain_replay_counters(
        &mut self,
        retain: &dyn Fn(PersistentReplayCounter) -> bool,
    ) -> Result<usize, security_store::Error> {
        retain_through_tombstones(self, retain)
    }

    fn store(&mut self, state: &PersistentSecurityState) -> Result<(), security_store::Error> {
        if !state.commissioned {
            record(&URGENT_RESET_ORDER, "security-reset");
        }
        self.state = Some(*state);
        Ok(())
    }

    fn tombstone_replay_counters(&mut self, _tombstone: ReplayCounterTombstone) -> Result<(), security_store::Error> {
        // Snapshot-only, as the trait's own default.
        Err(security_store::Error::Hardware)
    }

    fn visit_denied_devices(&mut self, _visitor: &mut dyn FnMut(DeniedDevice)) -> Result<(), security_store::Error> {
        Ok(())
    }

    fn visit_departed_keys(&mut self, _visitor: &mut dyn FnMut(DepartedKey)) -> Result<(), security_store::Error> {
        Ok(())
    }

    fn visit_replay_counters(
        &mut self,
        _visitor: &mut dyn FnMut(PersistentReplayCounter),
    ) -> Result<(), security_store::Error> {
        Ok(())
    }
}

/// An observer that records the first receive in [`PARENT_ORDER`].
struct ParentOrderingObserver;

impl RouterObserver<mock::Mac, Router> for ParentOrderingObserver {
    fn on_before_receive(_device: &ZigbeeDevice<mock::Mac, Router>, _timeout_us: u32) {
        record(&PARENT_ORDER, "receive");
    }

    fn on_commissioning_attempt(_device: &ZigbeeDevice<mock::Mac, Router>, _attempt: u32, _started_us: u32) {}

    fn on_fault(_device: &ZigbeeDevice<mock::Mac, Router>, _error: RouterAppError) {}

    fn on_frame_processed(_device: &ZigbeeDevice<mock::Mac, Router>, _event: Option<&StackEvent>, _elapsed_us: u32) {}

    fn on_frame_received(_device: &ZigbeeDevice<mock::Mac, Router>, _receive_elapsed_us: u32) {}

    fn on_network_ready(_device: &ZigbeeDevice<mock::Mac, Router>) {}

    fn on_secure_rejoin_attempt(_device: &ZigbeeDevice<mock::Mac, Router>, _started_us: u32) {}

    fn on_secure_rejoin_result(_device: &ZigbeeDevice<mock::Mac, Router>, _result: Result<u16, StartError>) {}

    fn on_stack_event(_device: &ZigbeeDevice<mock::Mac, Router>, _event: &StackEvent) {}

    fn on_start_result(_device: &ZigbeeDevice<mock::Mac, Router>, _result: Result<u16, StartError>) {}

    fn on_tick(_device: &ZigbeeDevice<mock::Mac, Router>, _elapsed_secs: u16, _result: &TickResult) {}

    fn on_urgent_factory_reset_result(_device: &ZigbeeDevice<mock::Mac, Router>, _result: Result<(), RouterAppError>) {}
}

/// A RAM APS table store whose next load can be made to fail: a transient
/// restore failure must not turn an unread snapshot into an empty successful
/// write on the next public lifecycle call.
struct ReadFailApsStore {
    /// Fail the next load.
    fail_read: bool,
    /// The backing store.
    inner:     aps_table_store::Ram,
}

impl ApsTableStore for ReadFailApsStore {
    fn load(&mut self) -> Result<Option<ApsTableSnapshot>, aps_table_store::Error> {
        if take(&mut self.fail_read) {
            return Err(aps_table_store::Error::Hardware);
        }
        self.inner.load()
    }

    fn load_into(&mut self, tables: &mut ApsTableSnapshot) -> Result<bool, aps_table_store::Error> {
        let Some(loaded) = self.load()? else {
            return Ok(false);
        };
        *tables = loaded;
        Ok(true)
    }

    fn store(&mut self, tables: &ApsTableSnapshot) -> Result<(), aps_table_store::Error> { self.inner.store(tables) }

    fn stored_is_nonempty(&mut self) -> Result<bool, aps_table_store::Error> {
        Ok(self.load()?.is_some_and(|tables| !tables.is_empty()))
    }
}

/// A diagnostics sink that records every event.
#[derive(Debug, Default)]
struct RecordingDiagnostics {
    /// The recorded events.
    events: Vec<DiagnosticEvent>,
}

impl Diagnostics for RecordingDiagnostics {
    fn record(&mut self, event: DiagnosticEvent) { self.events.push(event); }
}

/// A status sink that records every status.
#[derive(Debug, Default)]
struct RecordingStatus {
    /// The recorded statuses.
    events: Vec<RouterStatus>,
}

impl StatusSink for RecordingStatus {
    fn set(&mut self, status: RouterStatus) { self.events.push(status); }
}

/// An observer that counts the relay's hooks in [`RELAY_OBSERVER_COUNTS`].
struct RelayMetricsObserver;

impl RouterObserver<mock::Mac, RelayRouter> for RelayMetricsObserver {
    fn on_before_receive(_device: &ZigbeeDevice<mock::Mac, RelayRouter>, _timeout_us: u32) {
        let mut counts = locked(&RELAY_OBSERVER_COUNTS);
        counts.2 = counts.2.strict_add(1);
    }

    fn on_commissioning_attempt(_device: &ZigbeeDevice<mock::Mac, RelayRouter>, _attempt: u32, _started_us: u32) {
        let mut counts = locked(&RELAY_OBSERVER_COUNTS);
        counts.0 = counts.0.strict_add(1);
    }

    fn on_fault(_device: &ZigbeeDevice<mock::Mac, RelayRouter>, _error: RouterAppError) {}

    fn on_frame_processed(
        _device: &ZigbeeDevice<mock::Mac, RelayRouter>,
        _event: Option<&StackEvent>,
        _elapsed_us: u32,
    ) {
    }

    fn on_frame_received(_device: &ZigbeeDevice<mock::Mac, RelayRouter>, _receive_elapsed_us: u32) {}

    fn on_network_ready(_device: &ZigbeeDevice<mock::Mac, RelayRouter>) {
        let mut counts = locked(&RELAY_OBSERVER_COUNTS);
        counts.1 = counts.1.strict_add(1);
    }

    fn on_secure_rejoin_attempt(_device: &ZigbeeDevice<mock::Mac, RelayRouter>, _started_us: u32) {}

    fn on_secure_rejoin_result(_device: &ZigbeeDevice<mock::Mac, RelayRouter>, _result: Result<u16, StartError>) {}

    fn on_stack_event(_device: &ZigbeeDevice<mock::Mac, RelayRouter>, _event: &StackEvent) {}

    fn on_start_result(_device: &ZigbeeDevice<mock::Mac, RelayRouter>, _result: Result<u16, StartError>) {}

    fn on_tick(_device: &ZigbeeDevice<mock::Mac, RelayRouter>, _elapsed_secs: u16, _result: &TickResult) {}

    fn on_urgent_factory_reset_result(
        _device: &ZigbeeDevice<mock::Mac, RelayRouter>,
        _result: Result<(), RouterAppError>,
    ) {
    }
}

/// A supervisor that counts heartbeats.
#[derive(Debug, Default)]
struct TestSupervisor {
    /// The number of heartbeats.
    heartbeats:  u32,
    /// The longest wait the supervisor allows, if any.
    max_wait_ms: Option<u32>,
}

impl Supervisor for TestSupervisor {
    fn heartbeat(&mut self) { self.heartbeats = self.heartbeats.wrapping_add(1); }

    fn max_wait_ms(&self) -> Option<u32> { self.max_wait_ms }

    #[expect(clippy::panic, reason = "`Supervisor::reset` never returns: an unexpected reset fails the test")]
    fn reset(&mut self) -> ! { panic!("unexpected supervisor reset") }
}

/// An observer that records an urgent factory reset in
/// [`URGENT_RESET_ORDER`].
struct UrgentResetObserver;

impl RouterObserver<mock::Mac, Router> for UrgentResetObserver {
    fn on_before_receive(_device: &ZigbeeDevice<mock::Mac, Router>, _timeout_us: u32) {}

    fn on_commissioning_attempt(_device: &ZigbeeDevice<mock::Mac, Router>, _attempt: u32, _started_us: u32) {
        record(&URGENT_RESET_ORDER, "start");
    }

    fn on_fault(_device: &ZigbeeDevice<mock::Mac, Router>, _error: RouterAppError) {}

    fn on_frame_processed(_device: &ZigbeeDevice<mock::Mac, Router>, _event: Option<&StackEvent>, _elapsed_us: u32) {}

    fn on_frame_received(_device: &ZigbeeDevice<mock::Mac, Router>, _receive_elapsed_us: u32) {}

    fn on_network_ready(_device: &ZigbeeDevice<mock::Mac, Router>) {}

    fn on_secure_rejoin_attempt(_device: &ZigbeeDevice<mock::Mac, Router>, _started_us: u32) {}

    fn on_secure_rejoin_result(_device: &ZigbeeDevice<mock::Mac, Router>, _result: Result<u16, StartError>) {}

    fn on_stack_event(_device: &ZigbeeDevice<mock::Mac, Router>, _event: &StackEvent) {}

    fn on_start_result(_device: &ZigbeeDevice<mock::Mac, Router>, _result: Result<u16, StartError>) {}

    fn on_tick(_device: &ZigbeeDevice<mock::Mac, Router>, _elapsed_secs: u16, _result: &TickResult) {}

    fn on_urgent_factory_reset_result(_device: &ZigbeeDevice<mock::Mac, Router>, result: Result<(), RouterAppError>) {
        record(&URGENT_RESET_ORDER, if result.is_ok() { "reset-observer" } else { "reset-error" });
    }
}

/// With `green-power`, every routing frontend requires a durable GP Proxy
/// Table store: give each test app its own leaked RAM store (`gp_store`).
/// Without the feature the app is returned unchanged.
trait WithTestGpStore: Sized {
    /// The app with a durable GP Proxy Table store.
    fn with_test_gp_store(self) -> Self;
}

#[cfg(not(feature = "green-power"))]
impl<T> WithTestGpStore for T {
    fn with_test_gp_store(self) -> Self { self }
}

/// The relay frontend of the Leave authority tests.
type LeaveTestApp<'app> = RelayRouterApp<
    'app,
    mock::Mac,
    RamSecurityStateStore,
    TestProfile,
    RecordingStatus,
    TestSupervisor,
    RecordingDiagnostics,
>;

/// The application profile of the tests: a range extender.
type TestProfile = profile::Device<RangeExtender>;

/// The node under test as an always-on End Device.
fn always_on_end_device(profile: &TestProfile) -> ZigbeeDevice<mock::Mac, EndDevice> {
    let mut mac = mock::Mac::new(LOCAL_IEEE);
    mac.set_rx_delay_us(u32::MAX);
    endpoint_builder(mac, profile).device_type(DeviceType::EndDevice).build()
}

/// The number of APS replay floors in `store`.
fn aps_replay_count(store: &mut impl SecurityStateStore) -> usize {
    replay_counters(store).into_iter().filter(|replay| matches!(*replay, PersistentReplayCounter::Aps(_))).count()
}

/// An unsecured APS frame of `header` and `payload`.
fn aps_frame(header: &ApsHeader, payload: &[u8]) -> Vec<u8> {
    let mut buffer = [0_u8; 64];
    let header_len = header.serialize(&mut buffer);
    let mut frame = assert_some!(buffer.get(..header_len)).to_vec();
    frame.extend_from_slice(payload);
    frame
}

/// An APS table store holding the application link keys `keys` (partner,
/// key).
fn application_key_store(keys: &[([u8; 8], [u8; 16])]) -> aps_table_store::Ram {
    let mut aps_security = security::Context::new();
    for &(partner_address, key) in keys {
        assert_ok!(aps_security.add_key(ApsLinkKeyEntry::new(
            0,
            false,
            key,
            ApsKeyType::ApplicationLinkKey,
            0,
            0,
            partner_address
        )));
    }
    let snapshot = assert_ok!(ApsTableSnapshot::capture_with_security(
        EXTENDED_PAN_ID,
        &binding::Table::new(),
        &group::Table::new(),
        &aps_security,
    ));
    let mut aps_store = aps_table_store::Ram::new();
    assert_ok!(aps_store.store(&snapshot));
    aps_store
}

/// An application link key for `partner`, transported from the Trust Center
/// under the key-load key of the default Trust Center link key.
fn application_transport_key_frame(partner: [u8; 8], application_key: [u8; 16], nwk_frame_counter: u32) -> MacFrame {
    let mut command = vec![u8::from(ApsCommandId::TransportKey), 0x03];
    command.extend_from_slice(&application_key);
    command.extend_from_slice(&partner);
    command.push(1);
    let aps_header = ApsHeader::new(
        ApsFrameControl::new()
            .with_frame_type(u8::from(ApsFrameType::Command))
            .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
            .with_security(true)
            .with_ack_request(true),
        7,
    );
    let security_header =
        ApsSecurityHeader::new(1, None, (KEY_ID_KEY_LOAD << 3_u8) | (1 << 5_u8), Some(COORDINATOR_IEEE));
    let aps = secured_aps_frame(&aps_header, &security_header, &derive_key_load_key(&[0x5A; 16]), &command);
    secured_nwk_frame(
        NwkFrameType::Data,
        ShortAddress::COORDINATOR,
        COORDINATOR_IEEE,
        ShortAddress::new(SHORT_ADDRESS),
        nwk_frame_counter.truncate(),
        nwk_frame_counter,
        &aps,
    )
}

/// `header` with the security level `level` in the security control byte at
/// `control`: the authenticated data of a secured frame, whose level is
/// transmitted as zero.
fn authenticated_header(header: &[u8], control: usize, level: u8) -> Option<Vec<u8>> {
    let mut aad = header.to_vec();
    let byte = aad.get_mut(control)?;
    *byte = (*byte & !0x07) | level;
    Some(aad)
}

/// A ZCL Basic Reset to Factory Defaults from the coordinator.
fn basic_reset_frame() -> MacFrame {
    let zcl =
        frame::Frame::new_cluster_specific(0x42, CMD_RESET_TO_FACTORY_DEFAULTS, ClusterDirection::ClientToServer, true);
    let mut zcl_bytes = [0_u8; 16];
    let zcl_len = assert_ok!(zcl.serialize(&mut zcl_bytes));
    let aps_header = ApsHeader::new(
        ApsFrameControl::new()
            .with_frame_type(u8::from(ApsFrameType::Data))
            .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
            .with_ack_request(true),
        2,
    )
    .with_dst_endpoint(Some(1))
    .with_cluster_id(Some(ClusterId::BASIC.0))
    .with_profile_id(Some(PROFILE_HOME_AUTOMATION))
    .with_src_endpoint(Some(1));
    let aps = aps_frame(&aps_header, assert_some!(zcl_bytes.get(..zcl_len)));
    secured_nwk_frame(
        NwkFrameType::Data,
        ShortAddress::COORDINATOR,
        COORDINATOR_IEEE,
        ShortAddress::new(SHORT_ADDRESS),
        2,
        2,
        &aps,
    )
}

/// A ZDO Bind (or Unbind) request from the coordinator for the On/Off
/// cluster, optionally APS-secured with the Trust Center link key.
fn binding_request_frame(unbind: bool, frame_counter: u32, aps_secured: bool) -> MacFrame {
    let header = ApsHeader::new(
        ApsFrameControl::new()
            .with_frame_type(u8::from(ApsFrameType::Data))
            .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
            .with_ack_request(true)
            .with_security(aps_secured),
        frame_counter.truncate(),
    )
    .with_dst_endpoint(Some(0))
    .with_cluster_id(Some(if unbind { 0x0022 } else { 0x0021 }))
    .with_profile_id(Some(0))
    .with_src_endpoint(Some(0));
    let mut command = vec![9_u8];
    command.extend_from_slice(&LOCAL_IEEE);
    command.push(1);
    command.extend_from_slice(&0x0006_u16.to_le_bytes());
    command.push(3); // IEEE destination + endpoint
    command.extend_from_slice(&COORDINATOR_IEEE);
    command.push(1);
    let aps = if aps_secured {
        let security_header = ApsSecurityHeader::new(
            frame_counter,
            None,
            (KEY_ID_DATA_KEY << 3_u8) | (1 << 5_u8),
            Some(COORDINATOR_IEEE),
        );
        secured_aps_frame(&header, &security_header, &[0x5A; 16], &command)
    } else {
        aps_frame(&header, &command)
    };
    secured_nwk_frame(
        NwkFrameType::Data,
        ShortAddress::COORDINATOR,
        COORDINATOR_IEEE,
        ShortAddress::new(SHORT_ADDRESS),
        frame_counter.truncate(),
        frame_counter,
        &aps,
    )
}

/// An unsecured ZDO Bind (or Unbind) request from the coordinator.
fn binding_request_indication(unbind: bool, frame_counter: u32) -> McpsDataIndication {
    binding_request_with_security(unbind, frame_counter, false)
}

/// A ZDO Bind (or Unbind) request from the coordinator, as received.
fn binding_request_with_security(unbind: bool, frame_counter: u32, aps_secured: bool) -> McpsDataIndication {
    McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        binding_request_frame(unbind, frame_counter, aps_secured),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    )
}

/// The payloads of the Bind (or Unbind) responses `mac` sent.
fn binding_responses(mac: &mock::Mac, unbind: bool) -> Vec<Vec<u8>> {
    mac.tx_history()
        .iter()
        .filter_map(|record| {
            let (_, payload) = decrypt_outbound_nwk(&record.payload)?;
            let (header, header_len) = ApsHeader::parse(&payload)?;
            if header.cluster_id != Some(if unbind { 0x8022 } else { 0x8021 }) {
                return None;
            }
            payload.get(header_len..).map(<[u8]>::to_vec)
        })
        .collect()
}

/// A RAM APS table store holding one binding if `present`, else none.
fn binding_store(present: bool) -> aps_table_store::Ram {
    let mut bindings = binding::Table::new();
    if present {
        assert_ok!(bindings.add(binding::Entry::unicast(LOCAL_IEEE, 1, 6, COORDINATOR_IEEE, 1)));
    }
    let snapshot = assert_ok!(ApsTableSnapshot::capture(EXTENDED_PAN_ID, &bindings, &group::Table::new()));
    let mut store = aps_table_store::Ram::new();
    assert_ok!(store.store(&snapshot));
    store
}

/// Poll `future` to completion on this thread.
fn block_on<F>(future: F) -> F::Output
where
    F: Future,
{
    let mut context = Context::from_waker(Waker::noop());
    let mut pinned = pin!(future);
    loop {
        if let Poll::Ready(output) = pinned.as_mut().poll(&mut context) {
            return output;
        }
        thread::yield_now();
    }
}

/// A NWK address conflict report for `child_short` from the coordinator.
fn child_conflict_frame(child_short: u16, counter: u32) -> MacFrame {
    let [low, high] = child_short.to_le_bytes();
    let command = [u8::from(NwkCommandId::NetworkStatus), NetworkStatusCommand::ADDRESS_CONFLICT, low, high];
    secured_nwk_frame(
        NwkFrameType::Command,
        ShortAddress::COORDINATOR,
        COORDINATOR_IEEE,
        ShortAddress::new(SHORT_ADDRESS),
        counter.truncate(),
        counter,
        &command,
    )
}

/// A child's own Leave indication to this router.
#[cfg(not(feature = "global-aps-counter"))]
fn child_leave_frame(child_short: u16, child_ieee: [u8; 8], counter: u32) -> MacFrame {
    child_leave_frame_to(child_short, child_ieee, ShortAddress::new(SHORT_ADDRESS), counter)
}

/// A child's own Leave indication to `destination`.
fn child_leave_frame_to(child_short: u16, child_ieee: [u8; 8], destination: ShortAddress, counter: u32) -> MacFrame {
    let command = [u8::from(NwkCommandId::Leave), LeaveCommand::new(false, false, false).serialize()];
    secured_nwk_frame(
        NwkFrameType::Command,
        ShortAddress::new(child_short),
        child_ieee,
        destination,
        counter.truncate(),
        counter,
        &command,
    )
}

/// The persisted state of the node under test as a commissioned coordinator.
const fn commissioned_coordinator_state() -> PersistentSecurityState {
    let mut state = PersistentSecurityState::empty();
    state.commissioned = true;
    state.extended_pan_id = EXTENDED_PAN_ID;
    state.pan_id = PAN_ID;
    state.short_address = ShortAddress::COORDINATOR.get();
    state.ieee_address = LOCAL_IEEE;
    state.channel = CHANNEL;
    state.depth = 0;
    state.parent_address = 0xFFFF;
    state.update_id_valid = true;
    state.network_key = NETWORK_KEY;
    state.global_counter_limit = 0x800;
    state.tclk_counter_limit = 0x600;
    state
}

/// The persisted state of the node under test as a commissioned router.
const fn commissioned_router_state(rejoin_pending: bool) -> PersistentSecurityState {
    let mut state = PersistentSecurityState::empty();
    state.commissioned = true;
    state.extended_pan_id = EXTENDED_PAN_ID;
    state.pan_id = PAN_ID;
    state.short_address = SHORT_ADDRESS;
    state.ieee_address = LOCAL_IEEE;
    state.channel = CHANNEL;
    state.depth = 1;
    state.parent_address = 0x0000;
    state.update_id = 0;
    state.update_id_valid = true;
    state.network_key = NETWORK_KEY;
    state.key_sequence = 0;
    state.global_counter_limit = 0x400;
    state.tclk_present = true;
    state.trust_center_address = COORDINATOR_IEEE;
    state.trust_center_link_key = [0x5A; 16];
    state.tclk_counter_limit = 0x400;
    state.rejoin_pending = rejoin_pending;
    state
}

/// The commissioning attempts among `events`.
fn commissioning_attempts(events: &[DiagnosticEvent]) -> usize {
    events
        .iter()
        .filter(|event| matches!(**event, DiagnosticEvent::CommissioningAttempt { archetype: _, attempt: _ }))
        .count()
}

/// The node under test as a coordinator that can form on channel 11 or 15.
fn coordinator_device(profile: &TestProfile) -> ZigbeeDevice<mock::Mac, Router> {
    let mut mac = mock::Mac::new(LOCAL_IEEE);
    mac.set_rx_delay_us(u32::MAX);
    mac.add_energy(EdValue::new(11, 90));
    mac.add_energy(EdValue::new(15, 20));
    endpoint_builder(mac, profile).channels(ChannelMask::new((1_u32 << 11_u32) | (1_u32 << 15_u32))).build_coordinator()
}

/// A Trust Center coordinator over `device`, `security` and
/// `trust_center_store`, with a counting child store.
#[cfg(feature = "trust-center")]
fn counting_trust_center<'app, S, T>(
    device: &'app mut ZigbeeDevice<mock::Mac, Router>,
    security: &'app mut S,
    test_profile: &'app mut TestProfile,
    trust_center_store: T,
) -> Result<CountingTrustCenterApp<'app, S, T>, RouterAppError>
where
    S: SecurityStateStore,
    T: TrustCenterDeviceStore,
{
    TrustCenterCoordinatorApp::new(
        node::Node::new(device, security, test_profile),
        PersistentChildren::new(CountingChildStore::default()),
        trust_center_store,
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    )
    .map(WithTestGpStore::with_test_gp_store)
}

/// A MAC Data Request (poll) from the child `child_short`.
const fn data_request(child_short: u16) -> MacCommandEvent {
    MacCommandEvent::DataRequest(MlmeDataRequestIndication::new(
        None,
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        170,
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(child_short)),
    ))
}

/// The NWK header and the decrypted payload of an outgoing frame.
fn decrypt_outbound_nwk(frame: &MacFrame) -> Option<(NwkHeader, Vec<u8>)> {
    let bytes = frame.as_slice();
    let (header, header_len) = NwkHeader::parse(bytes)?;
    let rest = bytes.get(header_len..)?;
    if !header.frame_control.security() {
        return Some((header, rest.to_vec()));
    }
    let (security, security_len) = NwkSecurityHeader::parse(rest)?;
    let (head, ciphertext) = bytes.split_at_checked(header_len.checked_add(security_len)?)?;
    let aad = authenticated_header(head, header_len, 0x05)?;
    let payload = nwk_security::Context::new().decrypt(&aad, ciphertext, &NETWORK_KEY, &security)?;
    Some((header, payload.to_vec()))
}

/// Deliver `frame` from `source` to the Leave authority test app and run one
/// step.
fn deliver(app: &mut LeaveTestApp<'_>, source: ShortAddress, frame: MacFrame) -> StepEvents {
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        frame,
        false,
        MacAddress::Short(PanId::new(PAN_ID), source),
    ));
    assert_ok!(block_on(app.step()))
}

/// A `Device_annce` of `ieee_address` at `short_address`, broadcast by
/// `source_ieee` at `source_short` with the NWK frame counter `counter`.
#[cfg(feature = "trust-center")]
fn device_announce_frame(
    source_short: ShortAddress,
    source_ieee: [u8; 8],
    short_address: u16,
    ieee_address: [u8; 8],
    counter: u32,
) -> MacFrame {
    let sequence = counter.truncate();
    let header = ApsHeader::new(
        ApsFrameControl::new()
            .with_frame_type(u8::from(ApsFrameType::Data))
            .with_delivery_mode(u8::from(ApsDeliveryMode::Broadcast)),
        sequence,
    )
    .with_dst_endpoint(Some(0))
    .with_cluster_id(Some(0x0013))
    .with_profile_id(Some(0))
    .with_src_endpoint(Some(0));
    let mut payload = vec![sequence];
    payload.extend_from_slice(&short_address.to_le_bytes());
    payload.extend_from_slice(&ieee_address);
    payload.push(0x80);
    secured_nwk_frame(
        NwkFrameType::Data,
        source_short,
        source_ieee,
        ShortAddress::BROADCAST_RX_ON_WHEN_IDLE,
        sequence,
        counter,
        &aps_frame(&header, &payload),
    )
}

/// Deliver the Groups command `frame` from the coordinator to the Groups
/// test app and run one step.
fn deliver_groups_command(app: &mut GroupsApp<'_>, frame: MacFrame) {
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        frame,
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    assert_ok!(block_on(app.step()));
}

/// The node under test as a distributed-security router that can form on
/// channel 11 or 15.
fn distributed_router_device(profile: &TestProfile) -> ZigbeeDevice<mock::Mac, Router> {
    let mut mac = mock::Mac::new(LOCAL_IEEE);
    mac.set_rx_delay_us(u32::MAX);
    mac.add_energy(EdValue::new(11, 90));
    mac.add_energy(EdValue::new(15, 20));
    endpoint_builder(mac, profile).channels(ChannelMask::new((1_u32 << 11_u32) | (1_u32 << 15_u32))).build_router()
}

/// An always-on device builder on `mac` with the endpoint of `profile`.
fn endpoint_builder<M>(mac: M, profile: &TestProfile) -> builder::Device<M>
where
    M: MacDriver,
{
    ZigbeeDevice::builder(mac).power_mode(power::Mode::AlwaysOn).endpoint(
        profile.endpoint(),
        profile.profile_id(),
        profile.device_id(),
        |endpoint| profile.configure_endpoint(endpoint),
    )
}

/// The factory resets among `events`.
fn factory_resets(events: &[DiagnosticEvent]) -> usize {
    events.iter().filter(|event| matches!(**event, DiagnosticEvent::FactoryReset)).count()
}

/// A NWK-secured unicast ZCL Groups command from the coordinator to endpoint
/// 1.
fn groups_command_frame(command: CommandId, payload: &[u8], sequence: u8, frame_counter: u32) -> MacFrame {
    let mut zcl = frame::Frame::new_cluster_specific(sequence, command, ClusterDirection::ClientToServer, true);
    assert_ok!(zcl.payload.extend_from_slice(payload));
    let mut zcl_bytes = [0_u8; 32];
    let zcl_len = assert_ok!(zcl.serialize(&mut zcl_bytes));
    let aps_header = ApsHeader::new(
        ApsFrameControl::new()
            .with_frame_type(u8::from(ApsFrameType::Data))
            .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast)),
        sequence,
    )
    .with_dst_endpoint(Some(1))
    .with_cluster_id(Some(ClusterId::GROUPS.0))
    .with_profile_id(Some(PROFILE_HOME_AUTOMATION))
    .with_src_endpoint(Some(1));
    let aps = aps_frame(&aps_header, assert_some!(zcl_bytes.get(..zcl_len)));
    secured_nwk_frame(
        NwkFrameType::Data,
        ShortAddress::COORDINATOR,
        COORDINATOR_IEEE,
        ShortAddress::new(SHORT_ADDRESS),
        sequence,
        frame_counter,
        &aps,
    )
}

/// The beacon of the coordinator that permits the node under test to join.
fn join_beacon() -> PanDescriptor {
    PanDescriptor::new(
        CHANNEL,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        220,
        false,
        SuperframeSpec::default().with_association_permit(true).with_pan_coordinator(true),
        ZigbeeBeaconPayload::new(EXTENDED_PAN_ID)
            .with_protocol_id(0)
            .with_stack_profile(2)
            .with_protocol_version(2)
            .with_router_capacity(true)
            .with_device_depth(0)
            .with_end_device_capacity(true)
            .with_tx_offset([0xFF; 3])
            .with_update_id(0),
    )
}

/// A Leave command `leave` from `source` to `destination`.
fn leave_frame(
    source: ShortAddress,
    source_ieee: [u8; 8],
    destination: ShortAddress,
    leave: LeaveCommand,
    counter: u32,
) -> MacFrame {
    let command = [u8::from(NwkCommandId::Leave), leave.serialize()];
    secured_nwk_frame(NwkFrameType::Command, source, source_ieee, destination, counter.truncate(), counter, &command)
}

/// A Leave request from the coordinator, with or without rejoin.
fn leave_request_frame(rejoin: bool, counter: u32) -> MacFrame {
    let command = [u8::from(NwkCommandId::Leave), LeaveCommand::new(rejoin, false, true).serialize()];
    secured_nwk_frame(
        NwkFrameType::Command,
        ShortAddress::COORDINATOR,
        COORDINATOR_IEEE,
        ShortAddress::new(SHORT_ADDRESS),
        counter.truncate(),
        counter,
        &command,
    )
}

/// `mutex`'s value, also after a test that panicked while it held the lock.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> { mutex.lock().unwrap_or_else(PoisonError::into_inner) }

/// The number of incoming NWK replay floors in `store`. Incoming NWK replay
/// floors are RAM-only. The RAM test store records anything committed, so a
/// non-zero count means the runtime wrote one.
fn nwk_replay_count(store: &mut impl SecurityStateStore) -> usize {
    replay_counters(store).into_iter().filter(|replay| matches!(*replay, PersistentReplayCounter::Nwk(_))).count()
}

/// The sources of the incoming NWK replay floors in `store`.
#[cfg(feature = "trust-center")]
fn nwk_replay_sources(store: &mut impl SecurityStateStore) -> Vec<[u8; 8]> {
    replay_counters(store)
        .into_iter()
        .filter_map(|replay| {
            let PersistentReplayCounter::Nwk(nwk) = replay else {
                return None;
            };
            Some(nwk.source)
        })
        .collect()
}

/// The APS counters of the outgoing APS commands `command`, with the APS ACK
/// request bit `ack_request`.
fn outbound_aps_command_counters(mac: &mock::Mac, command: ApsCommandId, ack_request: bool) -> Vec<u8> {
    mac.tx_history()
        .iter()
        .filter_map(|record| {
            let (nwk, payload) = decrypt_outbound_nwk(&record.payload)?;
            if nwk.frame_control.frame_type() != u8::from(NwkFrameType::Data) {
                return None;
            }
            let (header, header_len) = ApsHeader::parse(&payload)?;
            if header.frame_control.frame_type() != u8::from(ApsFrameType::Command)
                || header.frame_control.ack_request() != ack_request
            {
                return None;
            }
            let body = payload.get(header_len..)?;
            let command_id = if header.frame_control.security() {
                let (security, security_len) = ApsSecurityHeader::parse(body)?;
                let (head, ciphertext) = payload.split_at_checked(header_len.checked_add(security_len)?)?;
                let aad = authenticated_header(head, header_len, SEC_LEVEL_ENC_MIC_32)?;
                security::Context::new().decrypt(&aad, ciphertext, &[0x5A; 16], &security)?.first().copied()
            } else {
                body.first().copied()
            };
            (command_id == Some(u8::from(command))).then_some(header.aps_counter)
        })
        .collect()
}

/// The number of outgoing APS ACKs.
fn outbound_aps_ack_count(mac: &mock::Mac) -> usize {
    mac.tx_history()
        .iter()
        .filter(|record| {
            decrypt_outbound_nwk(&record.payload).is_some_and(|(nwk, payload)| {
                nwk.frame_control.frame_type() == u8::from(NwkFrameType::Data)
                    && ApsHeader::parse(&payload)
                        .is_some_and(|(aps, _)| aps.frame_control.frame_type() == u8::from(ApsFrameType::Ack))
            })
        })
        .count()
}

/// The number of outgoing NWK commands `command`.
fn outbound_nwk_command_count(mac: &mock::Mac, command: NwkCommandId) -> usize {
    mac.tx_history()
        .iter()
        .filter(|record| {
            decrypt_outbound_nwk(&record.payload).is_some_and(|(header, payload)| {
                header.frame_control.frame_type() == u8::from(NwkFrameType::Command)
                    && payload.first().copied() == Some(u8::from(command))
            })
        })
        .count()
}

/// The APS counters of the outgoing APS commands `command`, none of which
/// may request an APS ACK.
fn outbound_unacked_aps_command_counters(mac: &mock::Mac, command: ApsCommandId) -> Vec<u8> {
    assert!(
        outbound_aps_command_counters(mac, command, true).is_empty(),
        "outgoing security commands must not request APS ACKs"
    );
    outbound_aps_command_counters(mac, command, false)
}

/// The node under test as a parent router.
fn parent_device(profile: &TestProfile) -> ZigbeeDevice<mock::Mac, Router> {
    let mut mac = mock::Mac::new(LOCAL_IEEE);
    mac.set_rx_delay_us(u32::MAX);
    endpoint_builder(mac, profile).build_router()
}

/// A secured sleepy or rx-on End Device child of the node under test.
const fn persistent_child(ieee_address: [u8; 8], short_address: u16, rx_on_when_idle: bool) -> PersistentChild {
    PersistentChild::new(ieee_address, short_address)
        .with_rx_on_when_idle(rx_on_when_idle)
        .with_security_capable(true)
        .with_is_router(false)
        .with_end_device_timeout(8)
        .with_removal_pending(false)
        .with_removal_attempts(0)
        .with_reassignment_address(None)
        .with_departure_pending(false)
}

/// `slot` filled with a poison pattern: every field must be written by an
/// in-place constructor.
#[cfg(feature = "trust-center")]
fn poisoned<T>(slot: &mut MaybeUninit<T>) -> &mut MaybeUninit<T> {
    slot.as_bytes_mut().fill(MaybeUninit::new(0xA5));
    slot
}

/// The application profile of the tests.
const fn profile() -> TestProfile {
    profile::Device::new(1, PROFILE_HOME_AUTOMATION, DeviceId::RANGE_EXTENDER, RangeExtender::new())
}

/// Commission a Trust Center over `security` and `trust_center_store`, and
/// provision the link key of each (device, key) in `keys`.
#[cfg(feature = "trust-center")]
fn provision_trust_center_keys(
    security: &mut RamSecurityStateStore,
    trust_center_store: &FaultTrustCenterStore,
    keys: &[([u8; 8], [u8; 16])],
) {
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let node = node::Node::new(&mut device, security, &mut test_profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        trust_center_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    for &(device_ieee, key) in keys {
        assert_ok!(app.provision_trust_center_link_key(device_ieee, key));
    }
}

/// Append `entry` to the order log `log`.
fn record(log: &Mutex<Vec<&'static str>>, entry: &'static str) { locked(log).push(entry); }

/// The node under test as a relay router.
fn relay_device(profile: &TestProfile) -> ZigbeeDevice<mock::Mac, RelayRouter> {
    let mut mac = mock::Mac::new(LOCAL_IEEE);
    mac.set_rx_delay_us(u32::MAX);
    endpoint_builder(mac, profile).build_relay()
}

/// A Leave request with Remove Children from the coordinator.
#[cfg(not(feature = "global-aps-counter"))]
fn remove_children_frame(rejoin: bool, counter: u32) -> MacFrame {
    let command = [u8::from(NwkCommandId::Leave), LeaveCommand::new(rejoin, true, true).serialize()];
    secured_nwk_frame(
        NwkFrameType::Command,
        ShortAddress::COORDINATOR,
        COORDINATOR_IEEE,
        ShortAddress::new(SHORT_ADDRESS),
        counter.truncate(),
        counter,
        &command,
    )
}

/// An APS Remove Device of `child` from the Trust Center.
fn remove_device_frame(child: [u8; 8], aps_counter: u8, aps_frame_counter: u32, nwk_frame_counter: u32) -> MacFrame {
    let mut command = vec![u8::from(ApsCommandId::RemoveDevice)];
    command.extend_from_slice(&child);
    secured_aps_command_frame(
        ShortAddress::COORDINATOR,
        COORDINATOR_IEEE,
        ShortAddress::new(SHORT_ADDRESS),
        [0x5A; 16],
        (aps_counter, aps_frame_counter, nwk_frame_counter),
        &command,
    )
}

/// The replay floors in `store`.
fn replay_counters(store: &mut impl SecurityStateStore) -> Vec<PersistentReplayCounter> {
    let mut replays = Vec::new();
    assert_ok!(store.visit_replay_counters(&mut |replay| replays.push(replay)));
    replays
}

/// A Request Key for a Trust Center link key from the Trust Center child
/// `child` (at 0x4480), secured with its link key `child_key` and the APS
/// counter, APS frame counter and NWK frame counter `counters`.
#[cfg(feature = "trust-center")]
fn request_key_indication(child: [u8; 8], child_key: [u8; 16], counters: (u8, u32, u32)) -> McpsDataIndication {
    McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        220,
        secured_aps_command_frame(ShortAddress::new(0x4480), child, ShortAddress::COORDINATOR, child_key, counters, &[
            u8::from(ApsCommandId::RequestKey),
            0x04,
        ]),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(0x4480)),
    )
}

/// [`SecurityStateStore::retain_replay_counters`] as the trait's default:
/// tombstone the first rejected floor until `retain` accepts every one.
fn retain_through_tombstones(
    store: &mut impl SecurityStateStore,
    retain: &dyn Fn(PersistentReplayCounter) -> bool,
) -> Result<usize, security_store::Error> {
    let mut removed = 0_usize;
    loop {
        let mut stale = None;
        store.visit_replay_counters(&mut |replay| {
            if stale.is_none() && !retain(replay) {
                stale = Some(replay);
            }
        })?;
        let Some(stale_replay) = stale else {
            return Ok(removed);
        };
        store.tombstone_replay_counters(ReplayCounterTombstone::ReplayDomain(stale_replay))?;
        removed = removed.saturating_add(1);
    }
}

/// Let the Leave authority test app run with an idle radio for `steps`
/// service slices.
fn run_idle(app: &mut LeaveTestApp<'_>, steps: usize) {
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    for _ in 0..steps {
        assert_ok!(block_on(app.step()));
    }
}

/// Script a join whose Transport-Key arrives directly, in the first bounded
/// receive window after association. A fixture that models a silent channel
/// (`set_rx_delay_us(u32::MAX)`) must restore it after `initialize()`.
fn script_fresh_router_join(device: &mut ZigbeeDevice<mock::Mac, Router>) {
    let mac = device.bdb_mut().zdo_mut().aps_mut().nwk_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.add_beacon(join_beacon());
    mac.set_associate_response(MlmeAssociateConfirm::new(ShortAddress::new(SHORT_ADDRESS), AssociationStatus::Success));
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        transport_key_frame(),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
}

/// The APS frame of `header` and `security` with `payload` encrypted under
/// `key`: the security level is authenticated but transmitted as zero.
fn secured_aps_frame(header: &ApsHeader, security: &ApsSecurityHeader, key: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut buffer = [0_u8; 96];
    let header_len = header.serialize(&mut buffer);
    let security_len = security.serialize(assert_some!(buffer.get_mut(header_len..)));
    let mut frame = assert_some!(buffer.get(..header_len.strict_add(security_len))).to_vec();
    let aad = assert_some!(authenticated_header(&frame, header_len, SEC_LEVEL_ENC_MIC_32));
    frame.extend_from_slice(&assert_some!(security::Context::new().encrypt(&aad, payload, key, security)));
    frame
}

/// An APS command, secured with `link_key`, from `source_short` to
/// `destination` with the APS counter, APS frame counter and NWK frame
/// counter `counters`.
fn secured_aps_command_frame(
    source_short: ShortAddress,
    source_ieee: [u8; 8],
    destination: ShortAddress,
    link_key: [u8; 16],
    counters: (u8, u32, u32),
    command: &[u8],
) -> MacFrame {
    let (aps_counter, aps_frame_counter, nwk_frame_counter) = counters;
    let aps_header = ApsHeader::new(
        ApsFrameControl::new()
            .with_frame_type(u8::from(ApsFrameType::Command))
            .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
            .with_security(true)
            .with_ack_request(true),
        aps_counter,
    );
    let security_header =
        ApsSecurityHeader::new(aps_frame_counter, None, (KEY_ID_DATA_KEY << 3_u8) | (1 << 5_u8), Some(source_ieee));
    let aps = secured_aps_frame(&aps_header, &security_header, &link_key, command);
    secured_nwk_frame(
        NwkFrameType::Data,
        source_short,
        source_ieee,
        destination,
        nwk_frame_counter.truncate(),
        nwk_frame_counter,
        &aps,
    )
}

/// A NWK frame `frame_type` with `payload` encrypted under the network key.
fn secured_nwk_frame(
    frame_type: NwkFrameType,
    source_short: ShortAddress,
    source_ieee: [u8; 8],
    destination: ShortAddress,
    sequence: u8,
    frame_counter: u32,
    payload: &[u8],
) -> MacFrame {
    let header = NwkHeader::new(
        NwkFrameControl::new().with_frame_type(u8::from(frame_type)).with_protocol_version(0x02).with_security(true),
        destination,
        source_short,
        5,
        sequence,
    );
    let security_header = NwkSecurityHeader::new(frame_counter, 0, NwkSecurityHeader::ZIGBEE_DEFAULT, source_ieee);
    let mut buffer = [0_u8; 128];
    let header_len = header.serialize(&mut buffer);
    let security_len = security_header.serialize(assert_some!(buffer.get_mut(header_len..)));
    let aad = assert_some!(buffer.get(..header_len.strict_add(security_len)));
    let encrypted = assert_some!(nwk_security::Context::new().encrypt(aad, payload, &NETWORK_KEY, &security_header));
    let mut frame = aad.to_vec();
    // The security level is authenticated but transmitted as zero.
    *assert_some!(frame.get_mut(header_len)) &= !0x07;
    frame.extend_from_slice(&encrypted);
    assert_some!(MacFrame::from_slice(&frame))
}

/// A RAM security store holding the commissioned router state.
fn security_store(rejoin_pending: bool) -> RamSecurityStateStore {
    let mut store = RamSecurityStateStore::new();
    assert_ok!(store.store(&commissioned_router_state(rejoin_pending)));
    store
}

/// The Trust Center's initial network key, APS-secured with the
/// key-transport key of the default Trust Center link key, in an unsecured
/// NWK frame to the joining router.
fn transport_key_frame() -> MacFrame {
    let mut command = vec![u8::from(ApsCommandId::TransportKey), 0x01];
    command.extend_from_slice(&NETWORK_KEY);
    command.push(0);
    command.extend_from_slice(&LOCAL_IEEE);
    command.extend_from_slice(&COORDINATOR_IEEE);
    let aps_header = ApsHeader::new(
        ApsFrameControl::new()
            .with_frame_type(u8::from(ApsFrameType::Command))
            .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
            .with_security(true),
        1,
    );
    let security_header =
        ApsSecurityHeader::new(1, None, (KEY_ID_KEY_TRANSPORT << 3_u8) | (1 << 5_u8), Some(COORDINATOR_IEEE));
    let transport_key = derive_key_transport_key(security::Context::new().default_tc_link_key());
    let aps = secured_aps_frame(&aps_header, &security_header, &transport_key, &command);
    let header = NwkHeader::new(
        NwkFrameControl::new().with_frame_type(u8::from(NwkFrameType::Data)).with_protocol_version(0x02),
        ShortAddress::new(SHORT_ADDRESS),
        ShortAddress::COORDINATOR,
        30,
        1,
    );
    let mut buffer = [0_u8; 128];
    let header_len = header.serialize(&mut buffer);
    let mut frame = assert_some!(buffer.get(..header_len)).to_vec();
    frame.extend_from_slice(&aps);
    assert_some!(MacFrame::from_slice(&frame))
}

/// Queue `frame` from `source_short` to the coordinator for the next step.
#[cfg(feature = "trust-center")]
fn queue_from(mac: &mut mock::Mac, source_short: u16, frame: MacFrame) {
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        210,
        frame,
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(source_short)),
    ));
}

/// An APS Update Device about `device_address` from the router
/// `source_short`, secured with its link key.
#[cfg(feature = "trust-center")]
fn update_device_frame(
    source_short: ShortAddress,
    source_ieee: [u8; 8],
    link_key: [u8; 16],
    device_address: [u8; 8],
    device_short_address: ShortAddress,
    counter: u32,
    status: ApsUpdateDeviceStatus,
) -> MacFrame {
    let mut command = vec![u8::from(ApsCommandId::UpdateDevice)];
    command.extend_from_slice(&device_address);
    command.extend_from_slice(&device_short_address.get().to_le_bytes());
    command.push(u8::from(status));
    secured_aps_command_frame(
        source_short,
        source_ieee,
        ShortAddress::COORDINATOR,
        link_key,
        (counter.truncate(), counter, counter),
        &command,
    )
}

// A ParentRouterApp has no Trust Center runtime to install the global APS
// reservation: with `global-aps-counter` its APS-secured sends are refused.
#[cfg(not(feature = "global-aps-counter"))]
#[test]
fn bind_store_failure_holds_response_ack_and_replay_across_reboot() {
    for aps_secured in [false, true] {
        assert_bind_store_failure_recovers_after_reboot(aps_secured);
    }
}

/// Assert that the APS ACK of a secured (un)bind request leaves before its
/// response.
#[cfg(not(feature = "global-aps-counter"))]
fn assert_ack_before_binding_response(mac: &mock::Mac, unbind: bool) {
    let frames: Vec<_> = mac
        .tx_history()
        .iter()
        .filter_map(|tx| {
            let (_, payload) = decrypt_outbound_nwk(&tx.payload)?;
            ApsHeader::parse(&payload).map(|(header, _)| header)
        })
        .collect();
    let ack =
        assert_some!(frames.iter().position(|header| header.frame_control.frame_type() == u8::from(ApsFrameType::Ack)));
    let response =
        assert_some!(frames.iter().position(|header| header.cluster_id == Some(if unbind { 0x8022 } else { 0x8021 })));
    assert!(ack < response, "the binding response leaves before the APS ACK");
}

/// After the power loss that followed a failed bind snapshot over
/// `security` and `aps_store`, the same (APS-secured if `aps_secured`)
/// request is accepted and answered.
#[cfg(not(feature = "global-aps-counter"))]
fn assert_bind_request_accepted_after_reboot(
    security: &mut RamSecurityStateStore,
    aps_store: aps_table_store::Ram,
    aps_secured: bool,
) {
    // Power loss before persistence: exactly the same authenticated request
    // remains acceptable, and the new response describes a durable binding.
    let mut reboot_profile = profile();
    let mut reboot_device = parent_device(&reboot_profile);
    let mut reboot = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node::Node::new(&mut reboot_device, security, &mut reboot_profile),
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(aps_store),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(reboot.initialize()));
    let reboot_mac = reboot.node_mut().device_mut().mac_mut();
    reboot_mac.clear_tx_history();
    reboot_mac.set_rx_delay_us(0);
    reboot_mac.enqueue_rx(binding_request_with_security(false, 100, aps_secured));
    assert_ok!(block_on(reboot.step()));
    assert_eq!(reboot.node().device().aps().binding_table().len(), 1);
    assert_eq!(assert_some!(assert_ok!(reboot.aps_tables_mut().store_mut().load())).bindings().len(), 1);
    assert_eq!(binding_responses(reboot.node().device().mac(), false), vec![vec![9, 0]]);
    assert_eq!(outbound_aps_ack_count(reboot.node().device().mac()), 1);
    assert!(
        reboot.node().device().bdb().zdo().nwk().security().has_frame_counter_for_key(&COORDINATOR_IEEE, 0),
        "the accepted request's NWK floor is held in RAM"
    );
    drop(reboot);
    assert_eq!(nwk_replay_count(security), 0);
}

/// A failed bind snapshot (APS-secured if `aps_secured`) holds the response,
/// the ACK and the replay floor, and the request is accepted after reboot.
#[cfg(not(feature = "global-aps-counter"))]
fn assert_bind_store_failure_recovers_after_reboot(aps_secured: bool) {
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let mut security = security_store(false);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node::Node::new(&mut device, &mut security, &mut test_profile),
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(FailingApsStore {
            inner:           aps_table_store::Ram::new(),
            fail_next_store: true,
        }),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.clear_tx_history();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(binding_request_with_security(false, 100, aps_secured));
    assert!(matches!(block_on(app.step()), Err(RouterAppError::ApsTables(_))));
    assert_eq!(app.node().device().aps().binding_table().len(), 1);
    assert_eq!(
        binding_responses(app.node().device().mac(), false),
        Vec::<Vec<u8>>::new(),
        "Bind SUCCESS must not escape a failed snapshot commit"
    );
    assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 0);
    let aps_store = take(&mut app.aps_tables_mut().store_mut().inner);
    drop(app);
    assert_eq!(nwk_replay_count(&mut security), 0);
    let mut escaped = Vec::new();
    assert_ok!(security.visit_replay_counters(&mut |floor| escaped.push(floor)));
    assert_eq!(escaped, Vec::<PersistentReplayCounter>::new(), "a replay floor escaped the failed snapshot");
    assert_bind_request_accepted_after_reboot(&mut security, aps_store, aps_secured);
}

#[test]
fn failed_initial_aps_restore_blocks_step_and_can_be_retried() {
    let mut bindings = binding::Table::new();
    assert_ok!(bindings.add(binding::Entry::unicast(LOCAL_IEEE, 1, 6, COORDINATOR_IEEE, 1)));
    let snapshot = assert_ok!(ApsTableSnapshot::capture(EXTENDED_PAN_ID, &bindings, &group::Table::new()));
    let mut stored = aps_table_store::Ram::new();
    assert_ok!(stored.store(&snapshot));
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let mut security = security_store(false);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node::Node::new(&mut device, &mut security, &mut test_profile),
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(ReadFailApsStore { inner: stored, fail_read: true }),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert!(matches!(block_on(app.initialize()), Err(RouterAppError::ApsTables(_))));
    assert!(app.node().device().is_joined());
    assert!(matches!(block_on(app.step()), Err(RouterAppError::NotInitialized)));
    assert_eq!(assert_some!(assert_ok!(app.aps_tables_mut().store_mut().inner.load())).bindings().len(), 1);
    assert_ok!(block_on(app.initialize()));
    assert_eq!(app.node().device().aps().binding_table().len(), 1);
    assert_ok!(block_on(app.step()));
    assert_eq!(assert_some!(assert_ok!(app.aps_tables_mut().store_mut().inner.load())).bindings().len(), 1);
}

// A ParentRouterApp has no Trust Center runtime to install the global APS
// reservation: with `global-aps-counter` its APS-secured sends are refused.
#[cfg(not(feature = "global-aps-counter"))]
#[test]
fn secured_bind_and_unbind_retry_each_durable_boundary_without_reapplying() {
    for unbind in [false, true] {
        // 0: APS-table snapshot failure, 2: APS replay-floor failure. The
        // former NWK replay-floor boundary (1) no longer exists: incoming NWK
        // floors are RAM-only and cannot fail durably.
        for failure in [0_u8, 2] {
            let mut test_profile = profile();
            let mut device = parent_device(&test_profile);
            let mut security = FailingApsReplayStore {
                inner: security_store(false),
                fail_next_aps_replay: failure == 2,
                ..Default::default()
            };
            let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
                node::Node::new(&mut device, &mut security, &mut test_profile),
                PersistentChildren::new(CountingChildStore::default()),
                PersistentApsTables::new(FailingApsStore {
                    inner:           binding_store(unbind),
                    fail_next_store: failure == 0,
                }),
                &POLICY,
                RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
            ))
            .with_test_gp_store();
            assert_ok!(block_on(app.initialize()));
            let mac = app.node_mut().device_mut().mac_mut();
            mac.clear_tx_history();
            mac.set_rx_delay_us(0);
            mac.enqueue_rx(binding_request_with_security(unbind, 100, true));
            let result = block_on(app.step());
            if failure == 0 {
                assert!(matches!(result, Err(RouterAppError::ApsTables(_))));
            } else {
                assert!(
                    matches!(
                        result,
                        Err(RouterAppError::Binding(binding_persistence::Error::Security(
                            security_store::Error::Hardware
                        )))
                    ),
                    "{result:?}"
                );
            }
            assert!(app.node().device().binding_persistence_pending());
            assert!(app.node().device().aps().pending_data_replay().is_some());
            if failure == 0 {
                assert_eq!(
                    block_on(app.node_mut().complete_binding_persistence()),
                    Err(binding_persistence::Error::SnapshotRequired)
                );
            }
            assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 0);
            assert_eq!(binding_responses(app.node().device().mac(), unbind), Vec::<Vec<u8>>::new());
            let durable_len = assert_some!(assert_ok!(app.aps_tables_mut().store_mut().inner.load())).bindings().len();
            assert_eq!(durable_len, usize::from(if failure == 0 { unbind } else { !unbind }));
            let (_, store) = app.node_mut().device_and_security_store_mut();
            let mut floors = Vec::new();
            assert_ok!(store.visit_replay_counters(&mut |floor| floors.push(floor)));
            assert_eq!(floors, Vec::<PersistentReplayCounter>::new(), "no replay floor before the retry");

            // Even a caller bypassing app.step cannot overwrite the held
            // request with another receive while persistence is pending.
            let next = binding_request_with_security(!unbind, 101, true);
            assert!(matches!(
                block_on(app.node_mut().process_incoming_deferred_reset(&next)),
                Err(node::Error::Persistence(security_store::Error::Full))
            ));
            assert!(matches!(
                block_on(app.node_mut().tick_steering(1)),
                Err(node::Error::Persistence(security_store::Error::Full))
            ));
            app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
            assert_ok!(block_on(app.step()));
            assert!(!app.node().device().binding_persistence_pending());
            assert_eq!(
                assert_some!(assert_ok!(app.aps_tables_mut().store_mut().inner.load())).bindings().len(),
                usize::from(!unbind)
            );
            assert_eq!(binding_responses(app.node().device().mac(), unbind), vec![vec![9, 0]]);
            assert_ack_before_binding_response(app.node().device().mac(), unbind);
            let (_, retried_store) = app.node_mut().device_and_security_store_mut();
            floors.clear();
            assert_ok!(retried_store.visit_replay_counters(&mut |floor| floors.push(floor)));
            assert_eq!(floors.len(), 1, "{floors:?}");
            assert!(matches!(floors.first(), Some(PersistentReplayCounter::Aps(_))));
        }
    }
}

#[test]
fn binding_ack_transport_failure_retains_ack_and_prepared_response() {
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let mut security = security_store(false);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node::Node::new(&mut device, &mut security, &mut test_profile),
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(binding_store(true)),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.clear_tx_history();
    mac.set_rx_delay_us(0);
    mac.set_tx_failures(100);
    mac.enqueue_rx(binding_request_indication(true, 100));
    assert!(matches!(
        block_on(app.step()),
        Err(RouterAppError::Binding(binding_persistence::Error::Acknowledgement(ApsStatus::NoAck)))
    ));
    assert!(app.node().device().binding_persistence_pending());
    assert!(assert_some!(assert_ok!(app.aps_tables_mut().store_mut().load())).bindings().is_empty());
    assert_eq!(binding_responses(app.node().device().mac(), true), Vec::<Vec<u8>>::new());
    app.node_mut().device_mut().mac_mut().set_tx_failures(0);
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 1);
    assert_eq!(binding_responses(app.node().device().mac(), true), vec![vec![9, 0]]);
    assert!(!app.node().device().binding_persistence_pending());
}

#[test]
fn relay_is_zero_child_forwarding_frontend_with_bounded_receive_and_static_observer() {
    assert_eq!(size_of::<NoChildren>(), 0);
    *assert_ok!(RELAY_OBSERVER_COUNTS.lock()) = (0, 0, 0);

    let mut profile = profile();
    let mut device = relay_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts =
        RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(RelayRouterApp::<_, _, _, _, _, _, RelayMetricsObserver>::new_observed(
        node, NoChildren, &POLICY, parts
    ))
    .with_test_gp_store();

    assert!(matches!(block_on(app.step()), Err(RouterAppError::NotInitialized)));
    assert_ok!(block_on(app.initialize()));
    assert_eq!(block_on(app.initialize()), Err(RouterAppError::AlreadyInitialized));
    assert!(app.node().device().is_joined());
    assert_eq!(app.node().device().device_type(), DeviceType::Router);
    assert_eq!(*assert_ok!(RELAY_OBSERVER_COUNTS.lock()), (1, 1, 0));

    let before = app.node().device().mac().monotonic_micros();
    let events = assert_ok!(block_on(app.step()));
    let after = app.node().device().mac().monotonic_micros();
    assert!(events.is_empty());
    assert_eq!(after.wrapping_sub(before), POLICY.max_receive_slice_us);
    assert_eq!(*assert_ok!(RELAY_OBSERVER_COUNTS.lock()), (1, 1, 1));
    assert!(app.parts().status.events.iter().any(|status| matches!(status, RouterStatus::Online {
        archetype:     NodeArchetype::RelayRouter,
        short_address: _,
        identifying:   _,
    })));
    assert!(app.parts().supervisor.heartbeats >= 2);
}

#[test]
fn always_on_end_device_is_a_non_routing_rx_on_leaf_with_reset_and_rejoin_lifecycle() {
    let mut profile = profile();
    let mut device = always_on_end_device(&profile);
    assert_eq!(device.device_type(), DeviceType::EndDevice);
    assert!(!device.is_sleepy());
    assert!(device.rx_on_when_idle(), "power::Mode::AlwaysOn must advertise macRxOnWhenIdle");

    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts =
        RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(AlwaysOnEndDeviceApp::new(node, &POLICY, parts));

    assert_ok!(block_on(app.initialize()));
    assert!(app.node().device().is_joined());
    assert_eq!(app.node().device().device_type(), DeviceType::EndDevice);
    assert!(app.node().device().rx_on_when_idle());
    assert!(app.parts().status.events.iter().any(|status| matches!(status, RouterStatus::Online {
        archetype:     NodeArchetype::AlwaysOnEndDevice,
        short_address: _,
        identifying:   _,
    })));

    assert_ok!(block_on(app.urgent_factory_reset_and_recommission()));
    assert!(!app.node().device().is_joined());
    assert!(!assert_some!(assert_ok!(app.node_mut().load_security_state())).commissioned);

    assert_ok!(block_on(app.step()));
    assert_eq!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .filter(|event| matches!(event, DiagnosticEvent::CommissioningAttempt { archetype: _, attempt: _ }))
            .count(),
        2,
        "the frontend must restart Network Steering after a local reset"
    );
}

#[test]
fn always_on_end_device_keeps_a_persisted_secure_rejoin_pending() {
    let mut profile = profile();
    let mut device = always_on_end_device(&profile);
    let mut security = security_store(true);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(AlwaysOnEndDeviceApp::new(node, &REJOIN_POLICY, parts));

    assert_ok!(block_on(app.initialize()));
    assert!(!app.node().device().is_joined());
    assert!(app.node().device().secure_rejoin_pending());
    assert!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .any(|event| { matches!(event, DiagnosticEvent::SecureRejoinPending { failures: 1 }) })
    );
}

#[test]
fn public_frontends_reject_role_mismatches_and_sleepy_routing_devices() {
    {
        let mut profile = profile();
        let mut device = coordinator_device(&profile);
        let mut security = RamSecurityStateStore::new();
        let node = node::Node::new(&mut device, &mut security, &mut profile);
        let result = ParentRouterApp::<_, _, _, _, _, _, _, NoObserver>::new(
            node,
            PersistentChildren::new(CountingChildStore::default()),
            &POLICY,
            RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
        );
        assert!(matches!(
            result,
            Err(RouterAppError::WrongDeviceType { expected: DeviceType::Router, actual: DeviceType::Coordinator })
        ));
    };

    {
        let mut profile = profile();
        let mac = mock::Mac::new(LOCAL_IEEE);
        let mut device = ZigbeeDevice::builder(mac)
            .power_mode(power::Mode::Sleepy { poll_interval_ms: 1_000, wake_duration_ms: 100 })
            .endpoint(profile.endpoint(), profile.profile_id(), profile.device_id(), |endpoint| {
                profile.configure_endpoint(endpoint)
            })
            .build_relay();
        let mut security = RamSecurityStateStore::new();
        let node = node::Node::new(&mut device, &mut security, &mut profile);
        let result = RelayRouterApp::<_, _, _, _, _, _, NoObserver>::new(
            node,
            NoChildren,
            &POLICY,
            RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
        );
        assert!(matches!(result, Err(RouterAppError::NotAlwaysOnDevice)));
    }
}

#[test]
fn always_on_end_device_rejects_sleepy_leaf_construction() {
    let mut profile = profile();
    let mut device = ZigbeeDevice::builder(mock::Mac::new(LOCAL_IEEE))
        .power_mode(power::Mode::Sleepy { poll_interval_ms: 1_000, wake_duration_ms: 100 })
        .device_type(DeviceType::EndDevice)
        .endpoint(profile.endpoint(), profile.profile_id(), profile.device_id(), |endpoint| {
            profile.configure_endpoint(endpoint)
        })
        .build();
    let mut security = RamSecurityStateStore::new();
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let result =
        AlwaysOnEndDeviceApp::new(node, &POLICY, RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics));
    assert!(matches!(result, Err(RouterAppError::NotAlwaysOnDevice)));
}

#[test]
fn parent_frontend_rejects_coordinator_persistence_without_consuming_counters() {
    let original = commissioned_coordinator_state();
    assert_ok!(original.validate());
    let mut security = RamSecurityStateStore::new();
    assert_ok!(security.store(&original));
    let mut profile = profile();
    let mut device = parent_device(&profile);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_eq!(
        block_on(app.initialize()),
        Err(RouterAppError::Start(StartError::PersistenceFailed(security_store::Error::Corrupt)))
    );
    drop(app);
    assert_eq!(
        assert_ok!(security.load()),
        Some(original),
        "typed parent startup must reject coordinator state before reserving counters"
    );
}

#[test]
fn distributed_frontend_fails_closed_without_a_provisioned_global_key() {
    let mut profile = profile();
    let mut device = distributed_router_device(&profile);
    let mut security = RamSecurityStateStore::new();
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(DistributedRouterApp::new(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default()),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));

    assert!(!app.node().device().is_joined());
    assert!(
        app.parts().diagnostics.events.iter().any(|event| {
            matches!(event, DiagnosticEvent::StartFailed { error: StartError::CommissioningFailed(_) })
        })
    );
    drop(app);
    assert!(assert_ok!(security.load()).is_none());
}

#[test]
fn distributed_frontend_forms_and_persists_a_router_owned_pan() {
    let mut profile = profile();
    let mut device = distributed_router_device(&profile);
    device.set_distributed_security_link_key(DISTRIBUTED_SECURITY_TEST_LINK_KEY);
    let mut security = RamSecurityStateStore::new();
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(DistributedRouterApp::new(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        &POLICY,
        RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default()),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));

    assert!(app.node().device().is_joined());
    assert_eq!(app.node().device().short_address(), ShortAddress::COORDINATOR.get());
    assert!(app.parts().status.events.iter().any(|status| {
        matches!(status, RouterStatus::Online {
            archetype:     NodeArchetype::DistributedRouter,
            short_address: 0,
            identifying:   _,
        })
    }));
    drop(app);

    let persisted = assert_some!(assert_ok!(security.load()));
    assert_eq!(persisted.short_address, ShortAddress::COORDINATOR.get());
    assert_eq!(persisted.depth, 0);
    assert_eq!(persisted.parent_address, 0xFFFF);
    assert!(persisted.node_join_link_key_type.is_distributed());
    assert_eq!(persisted.trust_center_address, [0xFF; 8]);
}

#[test]
fn distributed_pending_join_action_cannot_fall_back_to_network_steering() {
    let mut profile = profile();
    let mut device = distributed_router_device(&profile);
    let mut security = RamSecurityStateStore::new();
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(DistributedRouterApp::new(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert!(!app.node().device().is_joined());

    app.node_mut().device_mut().set_distributed_security_link_key(DISTRIBUTED_SECURITY_TEST_LINK_KEY);
    app.node_mut().device_mut().user_action(UserAction::Join);
    let events = assert_ok!(block_on(app.step()));

    assert!(matches!(events.tick, Some(StackEvent::Joined { short_address: 0, channel: _, pan_id: _ })));
    assert!(app.node().device().is_joined());
    drop(app);
    let persisted = assert_some!(assert_ok!(security.load()));
    assert_eq!(persisted.short_address, ShortAddress::COORDINATOR.get());
    assert_eq!(persisted.depth, 0);
    assert_eq!(persisted.parent_address, 0xFFFF);
    assert!(persisted.node_join_link_key_type.is_distributed());
}

#[test]
fn failed_fresh_commissioning_retries_with_bounded_exponential_delay() {
    let mut profile = profile();
    let mut device = relay_device(&profile);
    let mut security = RamSecurityStateStore::new();
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(RelayRouterApp::new(node, NoChildren, &FAST_RETRY_POLICY, parts)).with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert!(!app.node().device().is_joined());
    assert_eq!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .filter(|event| matches!(event, DiagnosticEvent::CommissioningAttempt { archetype: _, attempt: _ }))
            .count(),
        1
    );

    assert!(assert_ok!(block_on(app.step())).is_empty());
    assert!(assert_ok!(block_on(app.step())).is_empty());
    assert!(assert_ok!(block_on(app.step())).is_empty());
    assert_eq!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .filter(|event| matches!(event, DiagnosticEvent::CommissioningAttempt { archetype: _, attempt: _ }))
            .count(),
        2
    );
    assert!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .any(|event| { matches!(event, DiagnosticEvent::RetryScheduled { attempt: 3, delay_ms: 80 }) })
    );
}

#[test]
fn basic_reset_preserves_parent_network_and_child_state() {
    let mut child_table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(
        child_table.push(
            PersistentChild::new([0x66; 8], 0x5678)
                .with_rx_on_when_idle(false)
                .with_security_capable(true)
                .with_is_router(false)
                .with_end_device_timeout(8)
                .with_removal_pending(false)
                .with_removal_attempts(0)
                .with_reassignment_address(None)
                .with_departure_pending(false)
        )
    );
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::<_, _, _, _, _, _, _, NoObserver>::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(child_table)),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert!(app.node().device().is_joined());
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        basic_reset_frame(),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));

    let events = assert_ok!(block_on(app.step()));

    assert!(matches!(events.incoming, Some(StackEvent::BasicResetToFactoryDefaults)), "{events:?}");
    assert!(app.node().device().is_joined());
    assert!(assert_some!(assert_ok!(app.node_mut().load_security_state())).commissioned);
    assert_eq!(app.children().store().stores, 0);
    assert_eq!(assert_some!(app.children().store().table.as_ref()).len(), 1);
}

#[test]
fn urgent_parent_reset_preempts_due_retry_and_clears_journals_before_steering() {
    assert_ok!(URGENT_RESET_ORDER.lock()).clear();

    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let mut security = OrderedResetSecurityStore::default();
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let parts =
        RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(ParentRouterApp::<_, _, _, _, _, _, _, UrgentResetObserver>::new_observed(
        node,
        PersistentChildren::new(OrderedResetChildStore::default()),
        &FAST_RETRY_POLICY,
        parts,
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert!(!app.node().device().is_joined());
    assert_eq!(&*assert_ok!(URGENT_RESET_ORDER.lock()), &["start"]);

    assert_ok!(URGENT_RESET_ORDER.lock()).clear();
    app.parts_mut().status.events.clear();
    app.parts_mut().diagnostics.events.clear();
    block_on(app.node_mut().device_mut().mac_mut().delay_micros(FAST_RETRY_POLICY.join_retry_initial_ms * 1_000));

    assert_ok!(block_on(app.urgent_factory_reset_and_recommission()));

    assert_eq!(
        &*assert_ok!(URGENT_RESET_ORDER.lock()),
        &["security-reset", "child-clear", "reset-observer"],
        "the due retry must not enter steering while the urgent reset is running"
    );
    assert!(!app.node().device().is_joined());
    assert!(!assert_some!(assert_ok!(app.node_mut().load_security_state())).commissioned);
    assert_eq!(app.parts().status.events, [
        RouterStatus::Resetting { archetype: NodeArchetype::ParentRouter },
        RouterStatus::Recommissioning { archetype: NodeArchetype::ParentRouter, attempt: 2, retry_in_ms: 0 },
    ]);
    assert_eq!(app.parts().diagnostics.events, [
        DiagnosticEvent::FactoryReset,
        DiagnosticEvent::ChildTableCleared,
        DiagnosticEvent::RetryScheduled { attempt: 2, delay_ms: 0 },
    ]);

    assert!(assert_ok!(block_on(app.step())).is_empty());
    assert_eq!(
        &*assert_ok!(URGENT_RESET_ORDER.lock()),
        &["security-reset", "child-clear", "reset-observer", "start"],
        "fresh steering may begin only on the subsequent step"
    );
}

#[test]
fn parent_restores_children_before_receive_and_does_not_rewrite_clean_table() {
    assert_ok!(PARENT_ORDER.lock()).clear();
    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(
        table.push(
            PersistentChild::new([0x22; 8], 0x4567)
                .with_rx_on_when_idle(false)
                .with_security_capable(true)
                .with_is_router(false)
                .with_end_device_timeout(8)
                .with_removal_pending(false)
                .with_removal_attempts(0)
                .with_reassignment_address(None)
                .with_departure_pending(false)
        )
    );

    let mut profile = profile();
    let mut device = parent_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let child_store = OrderedChildStore { inner: CountingChildStore::with_table(table) };
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(ParentRouterApp::<_, _, _, _, _, _, _, ParentOrderingObserver>::new_observed(
        node,
        PersistentChildren::new(child_store),
        &POLICY,
        parts,
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert_eq!(&*assert_ok!(PARENT_ORDER.lock()), &["restore"]);
    assert!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .any(|event| { matches!(event, DiagnosticEvent::ChildrenRestored { count: 1 }) })
    );

    assert_ok!(block_on(app.step()));
    assert_eq!(&*assert_ok!(PARENT_ORDER.lock()), &["restore", "receive"]);
    assert_eq!(app.children().store().inner.stores, 0);
}

#[test]
fn parent_persists_only_when_dirty_and_clears_children_before_recommission() {
    let mut profile = profile();
    let mut device = parent_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics);
    let mut app =
        assert_ok!(ParentRouterApp::new(node, PersistentChildren::new(CountingChildStore::default()), &POLICY, parts))
            .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert_eq!(app.children().store().loads, 1);
    assert_eq!(app.children().store().stores, 0);

    assert_ok!(block_on(app.step()));
    assert_eq!(app.children().store().stores, 1, "the initially absent snapshot is committed once");
    assert_ok!(block_on(app.step()));
    assert_eq!(app.children().store().stores, 1, "an unchanged child table writes no flash");

    app.node_mut().device_mut().user_action(UserAction::FactoryReset);
    let events = assert_ok!(block_on(app.step()));
    assert!(matches!(events.tick, Some(StackEvent::Left)));
    assert_eq!(app.children().store().stores, 2, "recommissioning explicitly replaces the durable child table");
    assert!(assert_some!(app.children().store().table.as_ref()).is_empty());
    assert!(!app.node().device().is_joined());
}

#[test]
fn parent_resumes_and_completes_a_durable_remove_device_transaction() {
    const CHILD_IEEE: [u8; 8] = [0x66; 8];
    const CHILD_SHORT: u16 = 0x5678;

    let mut child_table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(
        child_table.push(
            PersistentChild::new(CHILD_IEEE, CHILD_SHORT)
                .with_rx_on_when_idle(true)
                .with_security_capable(true)
                .with_is_router(false)
                .with_end_device_timeout(8)
                .with_removal_pending(true)
                .with_removal_attempts(0)
                .with_reassignment_address(None)
                .with_departure_pending(false)
        )
    );
    let mut profile = profile();
    let mut device = parent_device(&profile);
    device.mac_mut().set_tx_failures(1);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(child_table)),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default()),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert_eq!(
        app.node().device().bdb().zdo().nwk().known_child_by_ieee(&CHILD_IEEE),
        Some(ShortAddress::new(CHILD_SHORT))
    );

    assert_ok!(block_on(app.step()));
    assert!(app.parts().diagnostics.events.iter().any(|event| {
        matches!(event, DiagnosticEvent::ChildRemovalRetry {
            child_address: CHILD_IEEE,
            short_address: CHILD_SHORT,
            attempts:      1,
            error:         _,
        })
    }));
    assert!(assert_some!(assert_some!(app.children().store().table.as_ref()).child(&CHILD_IEEE)).removal_pending);

    assert_ok!(block_on(app.step()));
    assert!(app.parts().diagnostics.events.iter().any(|event| {
        matches!(event, DiagnosticEvent::ChildRemovalCompleted {
            child_address: CHILD_IEEE,
            short_address: CHILD_SHORT,
            attempts:      2,
            delivered:     true,
        })
    }));
    assert!(app.node().device().bdb().zdo().nwk().known_child_by_ieee(&CHILD_IEEE).is_none());
    assert!(assert_some!(app.children().store().table.as_ref()).is_empty());
}

#[test]
fn secured_remove_device_store_failure_reboots_before_ack_or_child_leave() {
    const CHILD_IEEE: [u8; 8] = [0x61; 8];
    const CHILD_SHORT: u16 = 0x5611;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    child_store.fail_next_store();
    let mut security = security_store(false);

    {
        let mut test_profile = profile();
        let mut device = parent_device(&test_profile);
        let node = node::Node::new(&mut device, &mut security, &mut test_profile);
        let mut app = assert_ok!(ParentRouterApp::new(
            node,
            PersistentChildren::new(child_store.clone()),
            &POLICY,
            RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
        ))
        .with_test_gp_store();
        assert_ok!(block_on(app.initialize()));
        app.node_mut().device_mut().mac_mut().clear_tx_history();
        let mac = app.node_mut().device_mut().mac_mut();
        mac.set_rx_delay_us(0);
        mac.enqueue_rx(McpsDataIndication::new(
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
            220,
            remove_device_frame(CHILD_IEEE, 11, 11, 11),
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        ));

        assert!(matches!(block_on(app.step()), Err(RouterAppError::ChildStore(child_store::Error::Hardware))));
        assert!(
            app.node().device().mac().tx_history().is_empty(),
            "neither the APS ACK nor the child Leave may escape before the intent commit"
        );
    };

    assert!(!assert_some!(assert_some!(child_store.table()).child(&CHILD_IEEE)).removal_pending);
    assert_eq!(aps_replay_count(&mut security), 0);

    {
        let mut test_profile = profile();
        let mut device = parent_device(&test_profile);
        let node = node::Node::new(&mut device, &mut security, &mut test_profile);
        let mut app = assert_ok!(ParentRouterApp::new(
            node,
            PersistentChildren::new(child_store.clone()),
            &POLICY,
            RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
        ))
        .with_test_gp_store();
        assert_ok!(block_on(app.initialize()));
        app.node_mut().device_mut().mac_mut().clear_tx_history();
        let mac = app.node_mut().device_mut().mac_mut();
        mac.set_rx_delay_us(0);
        mac.enqueue_rx(McpsDataIndication::new(
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
            220,
            remove_device_frame(CHILD_IEEE, 11, 12, 12),
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        ));

        let events = assert_ok!(block_on(app.step()));
        assert!(matches!(
            events.incoming,
            Some(StackEvent::ApsSecurityIndication(apsme::SecurityIndication::RemoveDevice(_)))
        ));
        assert_eq!(
            outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::Leave),
            0,
            "the durable APS replay/ACK completes before servicing the child transaction"
        );
        assert!(assert_some!(assert_some!(child_store.table()).child(&CHILD_IEEE)).removal_pending);

        app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
        assert_ok!(block_on(app.step()));
        assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::Leave), 1);
        assert!(assert_some!(child_store.table()).is_empty());
    };

    assert_eq!(aps_replay_count(&mut security), 1);
    assert_eq!(child_store.store_attempts(), 3);
    assert_eq!(child_store.successful_stores(), 2);
}

#[test]
fn secured_remove_device_replay_failure_blocks_ack_and_child_leave_until_retry() {
    const CHILD_IEEE: [u8; 8] = [0x64; 8];
    const CHILD_SHORT: u16 = 0x5644;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let mut security =
        FailingApsReplayStore { inner: RamSecurityStateStore::new(), fail_next_aps_replay: true, ..Default::default() };
    assert_ok!(security.store(&commissioned_router_state(false)));
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        remove_device_frame(CHILD_IEEE, 41, 41, 41),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    mac.clear_tx_history();

    assert!(matches!(
        block_on(app.step()),
        Err(RouterAppError::Node(node::Error::Persistence(security_store::Error::Hardware)))
    ));
    assert!(assert_some!(assert_some!(child_store.table()).child(&CHILD_IEEE)).removal_pending);
    assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 0);
    assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::Leave), 0);

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 1);
    assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::Leave), 1);
    assert!(assert_some!(child_store.table()).is_empty());
    drop(app);
    assert_eq!(aps_replay_count(&mut security), 1);
}

#[test]
fn child_reassignment_store_failure_reboots_without_releasing_response() {
    const CHILD_IEEE: [u8; 8] = [0x62; 8];
    const CHILD_SHORT: u16 = 0x5622;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = security_store(false);

    {
        let mut test_profile = profile();
        let mut device = parent_device(&test_profile);
        let node = node::Node::new(&mut device, &mut security, &mut test_profile);
        let mut app = assert_ok!(ParentRouterApp::new(
            node,
            PersistentChildren::new(child_store.clone()),
            &POLICY,
            RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
        ))
        .with_test_gp_store();

        assert_ok!(block_on(app.initialize()));
        child_store.fail_next_store();
        let mac = app.node_mut().device_mut().mac_mut();
        mac.set_rx_delay_us(0);
        mac.enqueue_rx(McpsDataIndication::new(
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
            220,
            child_conflict_frame(CHILD_SHORT, 21),
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        ));
        mac.clear_tx_history();

        assert!(matches!(block_on(app.step()), Err(RouterAppError::ChildStore(child_store::Error::Hardware))));
        assert_eq!(
            outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::RejoinResponse),
            0,
            "no Rejoin Response may precede the reassignment journal"
        );
        assert!(assert_some!(child_store.table()).pending_reassignment().is_none());
    };

    assert_eq!(nwk_replay_count(&mut security), 0);
    let mut rebooted_profile = profile();
    let mut rebooted_device = parent_device(&rebooted_profile);
    let rebooted_node = node::Node::new(&mut rebooted_device, &mut security, &mut rebooted_profile);
    let mut rebooted = assert_ok!(ParentRouterApp::new(
        rebooted_node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(rebooted.initialize()));
    let mac = rebooted.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        child_conflict_frame(CHILD_SHORT, 22),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    mac.clear_tx_history();

    assert_ok!(block_on(rebooted.step()));
    assert_eq!(outbound_nwk_command_count(rebooted.node().device().mac(), NwkCommandId::RejoinResponse), 1);
    let committed = assert_some!(child_store.table());
    let child = assert_some!(committed.child(&CHILD_IEEE));
    assert_ne!(child.short_address, CHILD_SHORT);
    assert!(child.reassignment_address.is_none());
    drop(rebooted);
    assert_eq!(nwk_replay_count(&mut security), 0);
}

/// The reassignment intent is durable before the Rejoin Response leaves; the
/// accepted frame's NWK floor is RAM-only, so no replay write can block the
/// response, and the same frame is still rejected for the rest of the boot.
#[test]
fn secured_reassignment_response_follows_durable_intent_with_a_ram_replay_floor() {
    const CHILD_IEEE: [u8; 8] = [0x63; 8];
    const CHILD_SHORT: u16 = 0x5633;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = FailingApsReplayStore { inner: RamSecurityStateStore::new(), ..Default::default() };
    assert_ok!(security.store(&commissioned_router_state(false)));
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let conflict = || {
        McpsDataIndication::new(
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
            220,
            child_conflict_frame(CHILD_SHORT, 31),
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        )
    };
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(conflict());
    mac.clear_tx_history();

    assert_ok!(block_on(app.step()));
    assert_eq!(
        outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::RejoinResponse),
        1,
        "the durable reassignment releases exactly one response"
    );
    assert!(assert_some!(child_store.table()).pending_reassignment().is_none());

    // Same boot: the RAM floor rejects the accepted frame once more (an
    // exact duplicate).
    let replay_mac = app.node_mut().device_mut().mac_mut();
    replay_mac.clear_tx_history();
    replay_mac.set_rx_delay_us(0);
    replay_mac.enqueue_rx(conflict());
    let rejections = app.node().device().nwk_rx_security_stats().duplicate_rejections;
    assert_ok!(block_on(app.step()));
    assert_eq!(app.node().device().nwk_rx_security_stats().duplicate_rejections, rejections + 1);
    assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::RejoinResponse), 0);
    drop(app);
    assert_eq!(nwk_replay_count(&mut security), 0);
}

#[test]
fn sleepy_child_reassignment_commits_only_after_poll_delivery() {
    const CHILD_IEEE: [u8; 8] = [0x64; 8];
    const CHILD_SHORT: u16 = 0x5644;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, false)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = security_store(false);
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        child_conflict_frame(CHILD_SHORT, 32),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    mac.clear_tx_history();

    assert_ok!(block_on(app.step()));
    let staged = assert_some!(child_store.table());
    let replacement = assert_some!(staged.pending_reassignment().and_then(|child| child.reassignment_address));
    assert_eq!(assert_some!(staged.child(&CHILD_IEEE)).short_address, CHILD_SHORT);
    assert_eq!(app.node().device().bdb().zdo().nwk().indirect_queue().pending_count(ShortAddress::new(CHILD_SHORT)), 1);
    assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::RejoinResponse), 0);

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert_eq!(
        app.node().device().bdb().zdo().nwk().indirect_queue().pending_count(ShortAddress::new(CHILD_SHORT)),
        1,
        "repeated service must not duplicate the queued Rejoin Response"
    );
    assert_eq!(assert_some!(assert_some!(child_store.table()).child(&CHILD_IEEE)).short_address, CHILD_SHORT);

    app.node_mut().device_mut().mac_mut().enqueue_command_event(data_request(CHILD_SHORT));
    assert_ok!(block_on(app.step()));
    assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::RejoinResponse), 1);
    let committed = assert_some!(child_store.table());
    assert!(committed.pending_reassignment().is_none());
    assert_eq!(assert_some!(committed.child(&CHILD_IEEE)).short_address, replacement);
    assert_eq!(
        app.node().device().bdb().zdo().nwk().known_child_by_ieee(&CHILD_IEEE),
        Some(ShortAddress::new(replacement))
    );
}

#[test]
fn remove_device_cancels_a_sleepy_child_reassignment_response() {
    const CHILD_IEEE: [u8; 8] = [0x65; 8];
    const CHILD_SHORT: u16 = 0x5655;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, false)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = security_store(false);
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        child_conflict_frame(CHILD_SHORT, 33),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    mac.clear_tx_history();

    assert_ok!(block_on(app.step()));
    assert!(
        app.node()
            .device()
            .bdb()
            .zdo()
            .nwk()
            .has_pending_indirect_kind(ShortAddress::new(CHILD_SHORT), IndirectFrameKind::RejoinResponse)
    );
    assert!(assert_some!(child_store.table()).pending_reassignment().is_some());

    let remove_mac = app.node_mut().device_mut().mac_mut();
    remove_mac.set_rx_delay_us(0);
    remove_mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        remove_device_frame(CHILD_IEEE, 34, 34, 34),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    assert_ok!(block_on(app.step()));

    assert!(
        !app.node()
            .device()
            .bdb()
            .zdo()
            .nwk()
            .has_pending_indirect_kind(ShortAddress::new(CHILD_SHORT), IndirectFrameKind::RejoinResponse)
    );
    let staged = assert_some!(child_store.table());
    assert!(staged.pending_reassignment().is_none());
    assert_eq!(staged.pending_removal().map(|child| child.ieee_address), Some(CHILD_IEEE));
    assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::RejoinResponse), 0);
}

// A ParentRouterApp has no Trust Center runtime to install the global APS
// reservation: with `global-aps-counter` its APS-secured sends are refused.
#[cfg(not(feature = "global-aps-counter"))]
#[test]
fn child_departure_store_failure_reboots_without_device_left_notification() {
    const CHILD_IEEE: [u8; 8] = [0x65; 8];
    const CHILD_SHORT: u16 = 0x5655;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = security_store(false);

    {
        let mut test_profile = profile();
        let mut device = parent_device(&test_profile);
        let node = node::Node::new(&mut device, &mut security, &mut test_profile);
        let mut app = assert_ok!(ParentRouterApp::new(
            node,
            PersistentChildren::new(child_store.clone()),
            &POLICY,
            RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
        ))
        .with_test_gp_store();

        assert_ok!(block_on(app.initialize()));
        child_store.fail_next_store();
        let mac = app.node_mut().device_mut().mac_mut();
        mac.set_rx_delay_us(0);
        mac.enqueue_rx(McpsDataIndication::new(
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
            190,
            child_leave_frame(CHILD_SHORT, CHILD_IEEE, 51),
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(CHILD_SHORT)),
        ));
        mac.clear_tx_history();

        assert!(matches!(block_on(app.step()), Err(RouterAppError::ChildStore(child_store::Error::Hardware))));
        assert!(assert_some!(child_store.table()).pending_departure().is_none());
        assert_eq!(
            outbound_unacked_aps_command_counters(app.node().device().mac(), ApsCommandId::UpdateDevice),
            Vec::<u8>::new()
        );
    };

    assert_eq!(nwk_replay_count(&mut security), 0);
    let mut rebooted_profile = profile();
    let mut rebooted_device = parent_device(&rebooted_profile);
    let rebooted_node = node::Node::new(&mut rebooted_device, &mut security, &mut rebooted_profile);
    let mut rebooted = assert_ok!(ParentRouterApp::new(
        rebooted_node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(rebooted.initialize()));
    let mac = rebooted.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        190,
        child_leave_frame(CHILD_SHORT, CHILD_IEEE, 52),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(CHILD_SHORT)),
    ));
    mac.clear_tx_history();

    assert_ok!(block_on(rebooted.step()));
    let counters = outbound_unacked_aps_command_counters(rebooted.node().device().mac(), ApsCommandId::UpdateDevice);
    assert_eq!(counters.len(), 1);
    assert!(
        assert_some!(child_store.table()).pending_departure().is_none(),
        "local submission retires the send intent without any peer ACK"
    );
    rebooted.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(rebooted.step()));
    assert!(assert_some!(child_store.table()).is_empty());
    assert_eq!(
        outbound_unacked_aps_command_counters(rebooted.node().device().mac(), ApsCommandId::UpdateDevice).len(),
        1
    );
    drop(rebooted);
    assert_eq!(nwk_replay_count(&mut security), 0);
}

/// The departure intent is durable before Update-Device(device left) is
/// submitted; the child's NWK floor is RAM-only and needs no journal write.
// A ParentRouterApp has no Trust Center runtime to install the global APS
// reservation: with `global-aps-counter` its APS-secured sends are refused.
#[cfg(not(feature = "global-aps-counter"))]
#[test]
fn child_departure_releases_device_left_without_a_nwk_replay_write() {
    const CHILD_IEEE: [u8; 8] = [0x66; 8];
    const CHILD_SHORT: u16 = 0x5666;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = FailingApsReplayStore { inner: RamSecurityStateStore::new(), ..Default::default() };
    assert_ok!(security.store(&commissioned_router_state(false)));
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        190,
        child_leave_frame(CHILD_SHORT, CHILD_IEEE, 61),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(CHILD_SHORT)),
    ));
    mac.clear_tx_history();

    assert_ok!(block_on(app.step()));

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    let counters = outbound_unacked_aps_command_counters(app.node().device().mac(), ApsCommandId::UpdateDevice);
    assert_eq!(counters.len(), 1);
    assert!(assert_some!(child_store.table()).is_empty());
    assert_ok!(block_on(app.step()));
    assert!(assert_some!(child_store.table()).is_empty());
    assert_eq!(outbound_unacked_aps_command_counters(app.node().device().mac(), ApsCommandId::UpdateDevice).len(), 1);
    drop(app);
    assert_eq!(
        nwk_replay_count(&mut security),
        0,
        "revoking the departed child must tombstone its durable NWK replay domain"
    );
}

// A ParentRouterApp has no Trust Center runtime to install the global APS
// reservation: with `global-aps-counter` its APS-secured sends are refused.
#[cfg(not(feature = "global-aps-counter"))]
#[test]
fn remove_children_cascade_store_failure_reboots_before_child_or_parent_action() {
    const CHILD_IEEE: [u8; 8] = [0x67; 8];
    const CHILD_SHORT: u16 = 0x5677;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = security_store(false);

    {
        let mut test_profile = profile();
        let mut device = parent_device(&test_profile);
        let node = node::Node::new(&mut device, &mut security, &mut test_profile);
        let mut app = assert_ok!(ParentRouterApp::new(
            node,
            PersistentChildren::new(child_store.clone()),
            &POLICY,
            RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
        ))
        .with_test_gp_store();

        assert_ok!(block_on(app.initialize()));
        child_store.fail_next_store();
        let mac = app.node_mut().device_mut().mac_mut();
        mac.set_rx_delay_us(0);
        mac.enqueue_rx(McpsDataIndication::new(
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
            220,
            remove_children_frame(true, 71),
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        ));
        mac.clear_tx_history();

        assert!(matches!(block_on(app.step()), Err(RouterAppError::ChildStore(child_store::Error::Hardware))));
        assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::Leave), 0);
        assert!(app.node().device().is_joined());
        assert!(!assert_some!(child_store.table()).leave_cascade_pending());
    };

    assert_eq!(nwk_replay_count(&mut security), 0);
    let mut rebooted_profile = profile();
    let mut rebooted_device = parent_device(&rebooted_profile);
    let rebooted_node = node::Node::new(&mut rebooted_device, &mut security, &mut rebooted_profile);
    let mut rebooted = assert_ok!(ParentRouterApp::new(
        rebooted_node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default()),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(rebooted.initialize()));
    let mac = rebooted.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        remove_children_frame(true, 72),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    mac.clear_tx_history();

    assert_ok!(block_on(rebooted.step()));
    assert_eq!(outbound_nwk_command_count(rebooted.node().device().mac(), NwkCommandId::Leave), 1);
    let counters = outbound_unacked_aps_command_counters(rebooted.node().device().mac(), ApsCommandId::UpdateDevice);
    assert_eq!(counters.len(), 1);
    let completed = assert_some!(child_store.table());
    assert!(completed.is_empty());
    assert!(!completed.leave_cascade_pending());
    assert!(rebooted.parts().diagnostics.events.iter().any(|event| {
        matches!(
            event,
            DiagnosticEvent::SecureRejoinSucceeded { short_address: _ }
                | DiagnosticEvent::SecureRejoinFailed { error: _, failures: _ }
                | DiagnosticEvent::SecureRejoinPending { failures: _ }
        )
    }));
    assert!(
        rebooted.node().device().bdb().zdo().nwk().security().has_frame_counter_for_key(&COORDINATOR_IEEE, 0),
        "the accepted parent Leave floor remains valid in RAM while the router may rejoin the same network"
    );
    drop(rebooted);
    assert_eq!(nwk_replay_count(&mut security), 0);
}

/// The leave-cascade intent is durable before the children and the parent
/// act; the parent's NWK floor is RAM-only and needs no journal write.
// A ParentRouterApp has no Trust Center runtime to install the global APS
// reservation: with `global-aps-counter` its APS-secured sends are refused.
#[cfg(not(feature = "global-aps-counter"))]
#[test]
fn remove_children_cascade_acts_after_durable_intent_without_a_nwk_replay_write() {
    const CHILD_IEEE: [u8; 8] = [0x68; 8];
    const CHILD_SHORT: u16 = 0x5688;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = FailingApsReplayStore { inner: RamSecurityStateStore::new(), ..Default::default() };
    assert_ok!(security.store(&commissioned_router_state(false)));
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default()),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        remove_children_frame(true, 81),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    mac.clear_tx_history();

    assert_ok!(block_on(app.step()));

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::Leave), 1);
    let counters = outbound_unacked_aps_command_counters(app.node().device().mac(), ApsCommandId::UpdateDevice);
    assert_eq!(counters.len(), 1);
    assert!(assert_some!(child_store.table()).is_empty());
    assert!(app.parts().diagnostics.events.iter().any(|event| {
        matches!(
            event,
            DiagnosticEvent::SecureRejoinSucceeded { short_address: _ }
                | DiagnosticEvent::SecureRejoinFailed { error: _, failures: _ }
                | DiagnosticEvent::SecureRejoinPending { failures: _ }
        )
    }));
    drop(app);
    assert_eq!(nwk_replay_count(&mut security), 0);
}

// A ParentRouterApp has no Trust Center runtime to install the global APS
// reservation: with `global-aps-counter` its APS-secured sends are refused.
#[cfg(not(feature = "global-aps-counter"))]
#[test]
fn remove_children_cascade_waits_for_two_sleepy_children_and_device_left_submissions() {
    const CHILD1_IEEE: [u8; 8] = [0x69; 8];
    const CHILD1_SHORT: u16 = 0x5691;
    const CHILD2_IEEE: [u8; 8] = [0x6A; 8];
    const CHILD2_SHORT: u16 = 0x5692;

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD1_IEEE, CHILD1_SHORT, false)));
    assert_ok!(table.push(persistent_child(CHILD2_IEEE, CHILD2_SHORT, false)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = security_store(false);
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default()),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        remove_children_frame(true, 91),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    mac.clear_tx_history();

    assert_ok!(block_on(app.step()));
    let staged = assert_some!(child_store.table());
    assert!(staged.leave_cascade_pending());
    assert!(assert_some!(staged.child(&CHILD1_IEEE)).removal_pending);
    assert!(assert_some!(staged.child(&CHILD2_IEEE)).removal_pending);
    assert!(app.node().device().bdb().zdo().nwk().indirect_queue().has_pending(ShortAddress::new(CHILD1_SHORT)));
    assert_eq!(
        outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::Leave),
        0,
        "a sleepy child's Leave is not on air until its poll"
    );
    assert!(app.node().device().is_joined());

    app.node_mut().device_mut().mac_mut().enqueue_command_event(data_request(CHILD1_SHORT));
    assert_eq!(block_on(app.node_mut().device_mut().service_parent_commands()).processed, 1);
    assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::Leave), 1);

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    let first_update = outbound_unacked_aps_command_counters(app.node().device().mac(), ApsCommandId::UpdateDevice);
    assert_eq!(first_update.len(), 1);
    let after_first_poll = assert_some!(child_store.table());
    assert!(after_first_poll.leave_cascade_pending());
    assert!(after_first_poll.child(&CHILD1_IEEE).is_none());
    assert!(assert_some!(after_first_poll.child(&CHILD2_IEEE)).removal_pending);
    assert!(app.node().device().bdb().zdo().nwk().indirect_queue().has_pending(ShortAddress::new(CHILD2_SHORT)));
    assert!(app.node().device().is_joined());

    app.node_mut().device_mut().mac_mut().enqueue_command_event(data_request(CHILD2_SHORT));
    assert_eq!(block_on(app.node_mut().device_mut().service_parent_commands()).processed, 1);
    assert_eq!(outbound_nwk_command_count(app.node().device().mac(), NwkCommandId::Leave), 2);

    assert_ok!(block_on(app.step()));
    let updates = outbound_unacked_aps_command_counters(app.node().device().mac(), ApsCommandId::UpdateDevice);
    assert_eq!(updates.len(), 2);
    let completed = assert_some!(child_store.table());
    assert!(completed.is_empty());
    assert!(!completed.leave_cascade_pending());
    assert!(app.parts().diagnostics.events.iter().any(|event| {
        matches!(
            event,
            DiagnosticEvent::SecureRejoinSucceeded { short_address: _ }
                | DiagnosticEvent::SecureRejoinFailed { error: _, failures: _ }
                | DiagnosticEvent::SecureRejoinPending { failures: _ }
        )
    }));
}

#[test]
fn parent_restores_and_clears_durable_aps_tables_with_network_lifecycle() {
    let mut bindings = binding::Table::new();
    assert_ok!(bindings.add(binding::Entry::unicast(LOCAL_IEEE, 1, 0x0006, [0x77; 8], 1)));
    let mut groups = group::Table::new();
    assert!(groups.add_group(0x1234, 1));
    let snapshot = assert_ok!(ApsTableSnapshot::capture(EXTENDED_PAN_ID, &bindings, &groups));
    let mut aps_store = aps_table_store::Ram::new();
    assert_ok!(aps_store.store(&snapshot));

    let mut profile = profile();
    let mut device = parent_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(aps_store),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default()),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert_eq!(app.node().device().bdb().zdo().aps().binding_table().len(), 1);
    assert!(app.node().device().bdb().zdo().aps().group_table().is_member(0x1234, 1));
    assert!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .any(|event| matches!(event, DiagnosticEvent::ApsTablesRestored { count: 2 }))
    );

    app.node_mut().device_mut().user_action(UserAction::FactoryReset);
    let events = assert_ok!(block_on(app.step()));
    assert!(matches!(events.tick, Some(StackEvent::Left)));
    assert!(assert_some!(assert_ok!(app.aps_tables_mut().store_mut().load())).is_empty());
    assert!(app.parts().diagnostics.events.iter().any(|event| matches!(event, DiagnosticEvent::ApsTablesCleared)));
}

/// GP Proxy Basic lifecycle: the router frontend refuses to start without a
/// durable Proxy Table store, restores a stored table (and its GPEP group)
/// after the APS tables, and wipes it on factory reset.
#[cfg(feature = "green-power")]
#[test]
fn parent_restores_and_clears_durable_gp_proxy_table_with_network_lifecycle() {
    use zigbee_gp::{
        proxy::{self, DEFAULT_COUNTER_PERSIST_STRIDE, SinkGroup},
        types::{GpdId, KeyType, SecurityLevel},
    };
    use zigbee_runtime::gp_store::{GpProxyStore as _, PersistentGpProxyTable, RamGpProxyStore};

    const GP_GROUP: u16 = 0x0B84;
    const GPEP: u8 = 242;

    // No store: an explicit error, never a silently non-durable proxy.
    {
        let mut profile = profile();
        let mut device = parent_device(&profile);
        let mut security = security_store(false);
        let node = node::Node::new(&mut device, &mut security, &mut profile);
        let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
            node,
            PersistentChildren::new(CountingChildStore::default()),
            PersistentApsTables::new(aps_table_store::Ram::new()),
            &POLICY,
            RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default()),
        ));
        assert!(matches!(block_on(app.initialize()), Err(RouterAppError::GreenPowerStoreMissing)));
    };

    let mut entry = proxy::Entry::new(GpdId::SrcId(0x8765_4321));
    entry.security_level = SecurityLevel::Encrypted;
    entry.key_type = KeyType::IndividualKey;
    entry.key = Some([0x5A; 16]);
    entry.frame_counter = 7;
    entry.groupcast_radius = 0xFF;
    assert_ok!(entry.groups.push(SinkGroup::new(None, GP_GROUP)));
    let mut gp_store = RamGpProxyStore::new();
    assert_ok!(gp_store.store(&assert_ok!(PersistentGpProxyTable::capture(EXTENDED_PAN_ID, &[entry]))));

    let mut profile = profile();
    let mut device = parent_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(aps_table_store::Ram::new()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default()),
    ));
    app.set_green_power_store(&mut gp_store);

    assert_ok!(block_on(app.initialize()));
    let proxy_entries = app.node().device().gp_proxy().entries();
    assert_eq!(proxy_entries.len(), 1);
    // Skipped ahead by the counter persistence stride on restore.
    assert_eq!(assert_some!(proxy_entries.first()).frame_counter, 7 + DEFAULT_COUNTER_PERSIST_STRIDE - 1);
    assert!(app.node().device().bdb().zdo().aps().group_table().is_member(GP_GROUP, GPEP));
    assert!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .any(|event| matches!(event, DiagnosticEvent::GpProxyTableRestored { count: 1 }))
    );

    app.node_mut().device_mut().user_action(UserAction::FactoryReset);
    let events = assert_ok!(block_on(app.step()));
    assert!(matches!(events.tick, Some(StackEvent::Left)));
    assert_eq!(app.node().device().gp_proxy().entries(), []);
    assert!(app.parts().diagnostics.events.iter().any(|event| matches!(event, DiagnosticEvent::GpProxyTableCleared)));
    drop(app);
    let mut reloaded = PersistentGpProxyTable::default();
    assert!(assert_ok!(gp_store.load_into(&mut reloaded)));
    assert!(reloaded.is_empty());
}

/// HW-04 trigger coverage for the group-table persistence path that the
/// TLSR8258 HIL could not reach over real RF: a received ZCL Groups
/// Add/Remove Group must drive the runtime group bridge and then the same
/// `persist_aps_tables_if_dirty` -> `ApsTableStore::store` operation.
#[test]
fn received_groups_commands_persist_the_aps_group_table() {
    const GROUP: u16 = 0x2345;

    let mut profile =
        profile::Device::new(1, PROFILE_HOME_AUTOMATION, DeviceId::RANGE_EXTENDER, GroupsRangeExtender::default());
    let mut mac = mock::Mac::new(LOCAL_IEEE);
    mac.set_rx_delay_us(u32::MAX);
    let mut device = ZigbeeDevice::builder(mac)
        .power_mode(power::Mode::AlwaysOn)
        .endpoint(profile.endpoint(), profile.profile_id(), profile.device_id(), |endpoint| {
            profile.configure_endpoint(endpoint)
        })
        .build_router();
    let mut security = security_store(false);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node::Node::new(&mut device, &mut security, &mut profile),
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(aps_table_store::Ram::new()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    assert_ok!(block_on(app.step()));
    let initial = assert_ok!(app.aps_tables_mut().store_mut().load());
    assert!(initial.as_ref().is_none_or(ApsTableSnapshot::is_empty));
    let [group_low, group_high] = GROUP.to_le_bytes();

    deliver_groups_command(&mut app, groups_command_frame(CMD_ADD_GROUP, &[group_low, group_high, 0], 10, 10));
    assert!(app.node().device().bdb().zdo().aps().group_table().is_member(GROUP, 1));
    let added = assert_some!(assert_ok!(app.aps_tables_mut().store_mut().load()));
    assert!(added.matches_network(&EXTENDED_PAN_ID));
    assert!(added.groups().is_member(GROUP, 1), "Add Group reaches the durable APS table store");

    deliver_groups_command(&mut app, groups_command_frame(CMD_REMOVE_GROUP, &[group_low, group_high], 11, 11));
    assert!(!app.node().device().bdb().zdo().aps().group_table().is_member(GROUP, 1));
    let removed = assert_some!(assert_ok!(app.aps_tables_mut().store_mut().load()));
    assert!(!removed.groups().is_member(GROUP, 1), "Remove Group reaches the durable APS table store");
}

#[test]
fn application_transport_key_is_persisted_before_replay_commit_and_ack() {
    let partner = [0x73; 8];
    let application_key = [0xA7; 16];
    let mut profile = profile();
    let mut device = parent_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(FailingApsStore {
            inner:           aps_table_store::Ram::new(),
            fail_next_store: true,
        }),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        application_transport_key_frame(partner, application_key, 3),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    app.node_mut().device_mut().mac_mut().clear_tx_history();

    let first_step = block_on(app.step());
    assert!(
        matches!(first_step, Err(RouterAppError::ApsTables(aps_table_store::Error::Hardware))),
        "unexpected first step: {first_step:?}"
    );
    assert!(app.node().device().mac().tx_history().is_empty());
    assert!(app.node().device().application_key_persistence_pending());
    assert!(app.node().device().pending_application_key_replay().is_some());

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert!(!app.node().device().application_key_persistence_pending());
    assert!(app.node().device().pending_application_key_replay().is_none());
    assert_eq!(app.node().device().mac().tx_history().len(), 1);
    let snapshot = assert_some!(assert_ok!(app.aps_tables_mut().store_mut().inner.load()));
    assert_eq!(snapshot.application_keys().len(), 1);
    let stored_key = assert_some!(snapshot.application_keys().first());
    assert_eq!(stored_key.partner_address, partner);
    assert_eq!(stored_key.key, application_key);
}

#[test]
fn application_transport_key_retries_after_reboot_before_aps_table_commit() {
    let partner = [0x74; 8];
    let application_key = [0xA8; 16];
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(FailingApsStore {
            inner:           aps_table_store::Ram::new(),
            fail_next_store: true,
        }),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        application_transport_key_frame(partner, application_key, 3),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    app.node_mut().device_mut().mac_mut().clear_tx_history();

    assert!(matches!(block_on(app.step()), Err(RouterAppError::ApsTables(aps_table_store::Error::Hardware))));
    assert!(app.node().device().mac().tx_history().is_empty());
    let mut aps_store = take(&mut app.aps_tables_mut().store_mut().inner);
    assert!(assert_ok!(aps_store.load()).is_none());
    drop(app);
    assert_eq!(aps_replay_count(&mut security), 0);

    let mut rebooted_profile = profile();
    let mut rebooted_device = parent_device(&rebooted_profile);
    let rebooted_node = node::Node::new(&mut rebooted_device, &mut security, &mut rebooted_profile);
    let mut rebooted = assert_ok!(ParentRouterApp::new_with_aps_tables(
        rebooted_node,
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(aps_store),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(rebooted.initialize()));
    let rebooted_mac = rebooted.node_mut().device_mut().mac_mut();
    rebooted_mac.set_rx_delay_us(0);
    rebooted_mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        application_transport_key_frame(partner, application_key, 4),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    rebooted.node_mut().device_mut().mac_mut().clear_tx_history();

    assert_ok!(block_on(rebooted.step()));
    assert_eq!(rebooted.node().device().mac().tx_history().len(), 1);
    let snapshot = assert_some!(assert_ok!(rebooted.aps_tables_mut().store_mut().load()));
    assert_eq!(snapshot.application_keys().len(), 1);
    let stored_key = assert_some!(snapshot.application_keys().first());
    assert_eq!(stored_key.partner_address, partner);
    assert_eq!(stored_key.key, application_key);
    drop(rebooted);
    assert_eq!(aps_replay_count(&mut security), 1);
}

#[test]
fn application_transport_key_retries_after_reboot_before_replay_commit() {
    let partner = [0x75; 8];
    let application_key = [0xA9; 16];
    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let mut security =
        FailingApsReplayStore { inner: RamSecurityStateStore::new(), fail_next_aps_replay: true, ..Default::default() };
    assert_ok!(security.store(&commissioned_router_state(false)));
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(aps_table_store::Ram::new()),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        application_transport_key_frame(partner, application_key, 3),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    app.node_mut().device_mut().mac_mut().clear_tx_history();

    assert!(matches!(
        block_on(app.step()),
        Err(RouterAppError::Node(node::Error::Persistence(security_store::Error::Hardware)))
    ));
    assert!(app.node().device().mac().tx_history().is_empty());
    let mut aps_store = take(app.aps_tables_mut().store_mut());
    let committed_snapshot = assert_some!(assert_ok!(aps_store.load()));
    assert_eq!(committed_snapshot.application_keys().len(), 1);
    drop(app);
    assert_eq!(aps_replay_count(&mut security), 0);

    let mut rebooted_profile = profile();
    let mut rebooted_device = parent_device(&rebooted_profile);
    let rebooted_node = node::Node::new(&mut rebooted_device, &mut security, &mut rebooted_profile);
    let mut rebooted = assert_ok!(ParentRouterApp::new_with_aps_tables(
        rebooted_node,
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(aps_store),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(rebooted.initialize()));
    let restored_snapshot = assert_some!(assert_ok!(rebooted.aps_tables_mut().store_mut().load()));
    let rebooted_mac = rebooted.node_mut().device_mut().mac_mut();
    rebooted_mac.set_rx_delay_us(0);
    rebooted_mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        application_transport_key_frame(partner, application_key, 4),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    rebooted.node_mut().device_mut().mac_mut().clear_tx_history();

    assert_ok!(block_on(rebooted.step()));
    assert_eq!(rebooted.node().device().mac().tx_history().len(), 1);
    assert_eq!(assert_some!(assert_ok!(rebooted.aps_tables_mut().store_mut().load())), restored_snapshot);
    drop(rebooted);
    assert_eq!(aps_replay_count(&mut security), 1);
}

#[test]
fn application_key_replacement_tombstone_failure_retries_after_reboot() {
    let partner = [0x76; 8];
    let unrelated_partner = [0x77; 8];
    let old_key = [0xB1; 16];
    let new_key = [0xB2; 16];
    let unrelated_key = old_key;

    let aps_store = application_key_store(&[(partner, old_key), (unrelated_partner, unrelated_key)]);

    let old_replay = PersistentReplayCounter::Aps(ApsReplayCounter::from_verified(
        ApsKeyOrigin::KeyPair { partner, key_type: ApsKeyType::ApplicationLinkKey },
        partner,
        &old_key,
        23,
    ));
    let unrelated_replay = PersistentReplayCounter::Aps(ApsReplayCounter::from_verified(
        ApsKeyOrigin::KeyPair { partner: unrelated_partner, key_type: ApsKeyType::ApplicationLinkKey },
        unrelated_partner,
        &unrelated_key,
        31,
    ));
    let mut security = FailingApsReplayStore::default();
    assert_ok!(security.store(&commissioned_router_state(false)));
    assert_ok!(security.commit_replay_counter(old_replay));
    assert_ok!(security.commit_replay_counter(unrelated_replay));

    let mut test_profile = profile();
    let mut device = parent_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(ParentRouterApp::new_with_aps_tables(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(aps_store),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(0);
    app.node_mut().device_mut().mac_mut().enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        application_transport_key_frame(partner, new_key, 3),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    app.node_mut().device_mut().mac_mut().clear_tx_history();
    app.node_mut().device_and_security_store_mut().1.fail_next_tombstone = true;

    assert!(matches!(
        block_on(app.step()),
        Err(RouterAppError::Node(node::Error::Persistence(security_store::Error::Hardware)))
    ));
    assert!(app.node().device().mac().tx_history().is_empty());
    assert!(app.node().device().application_key_persistence_pending());
    assert_eq!(
        assert_some!(
            assert_some!(assert_ok!(app.aps_tables_mut().store_mut().load()))
                .application_keys()
                .iter()
                .find(|entry| entry.partner_address == partner)
        )
        .key,
        new_key,
        "replacement state commits before replay retirement is attempted"
    );
    let retained_after_failure = replay_counters(app.node_mut().device_and_security_store_mut().1);
    assert!(retained_after_failure.contains(&old_replay));
    assert!(retained_after_failure.contains(&unrelated_replay));

    let persisted_aps_store = take(app.aps_tables_mut().store_mut());
    drop(app);

    let mut rebooted_profile = profile();
    let mut rebooted_device = parent_device(&rebooted_profile);
    let rebooted_node = node::Node::new(&mut rebooted_device, &mut security, &mut rebooted_profile);
    let mut rebooted = assert_ok!(ParentRouterApp::new_with_aps_tables(
        rebooted_node,
        PersistentChildren::new(CountingChildStore::default()),
        PersistentApsTables::new(persisted_aps_store),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(rebooted.initialize()));
    let retained_after_reboot = replay_counters(rebooted.node_mut().device_and_security_store_mut().1);
    assert!(!retained_after_reboot.contains(&old_replay));
    assert!(retained_after_reboot.contains(&unrelated_replay));
    assert_eq!(
        assert_some!(rebooted.node().device().aps().security().find_key(&partner, ApsKeyType::ApplicationLinkKey)).key,
        new_key
    );
}

#[test]
fn deferred_parent_reset_preserves_journals_until_the_caller_commits() {
    let mut child_table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(
        child_table.push(
            PersistentChild::new([0x77; 8], 0x6789)
                .with_rx_on_when_idle(false)
                .with_security_capable(true)
                .with_is_router(false)
                .with_end_device_timeout(8)
                .with_removal_pending(false)
                .with_removal_attempts(0)
                .with_reassignment_address(None)
                .with_departure_pending(false)
        )
    );
    let mut profile = profile();
    let mut device = parent_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics);
    let mut app = assert_ok!(ParentRouterApp::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(child_table)),
        &POLICY,
        parts,
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    app.node_mut().device_mut().user_action(UserAction::FactoryReset);

    let events = assert_ok!(block_on(app.step_deferred_factory_reset()));
    assert!(matches!(events.tick, Some(StackEvent::Left)));
    assert!(app.factory_reset_pending());
    assert!(app.node().device().is_joined());
    assert!(assert_some!(assert_ok!(app.node_mut().load_security_state())).commissioned);
    assert_eq!(app.children().store().stores, 0);

    assert_ok!(block_on(app.complete_pending_factory_reset_and_recommission()));
    assert!(!app.factory_reset_pending());
    assert!(!app.node().device().is_joined());
    assert_eq!(app.children().store().stores, 1);
    assert!(assert_some!(app.children().store().table.as_ref()).is_empty());
}

#[test]
fn runtime_run_again_shortens_the_next_monotonic_receive_window() {
    let mut profile = profile();
    let mut device = parent_device(&profile);
    script_fresh_router_join(&mut device);
    let mut security = RamSecurityStateStore::new();
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(ParentRouterApp::<_, _, _, _, _, _, _, NoObserver>::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(PersistentChildTable::default())),
        &RUN_AGAIN_POLICY,
        parts,
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert!(app.node().device().is_joined());

    assert_ok!(block_on(app.step()));
    assert!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .any(|event| { matches!(event, DiagnosticEvent::RunAgain { delay_ms: 50 }) })
    );

    let before = app.node().device().mac().monotonic_micros();
    assert_ok!(block_on(app.step()));
    let after = app.node().device().mac().monotonic_micros();
    assert_eq!(after.wrapping_sub(before), 50_000, "RunAgain(50) must preempt the 200 ms default receive slice");
}

/// The host clears the coordinator's live and durable GP Proxy Table on
/// request (EZSP `gpClearProxyTable`).
#[cfg(feature = "green-power")]
#[test]
fn coordinator_clears_the_gp_proxy_table_on_request() {
    use zigbee_gp::{proxy, types::GpdId};
    use zigbee_runtime::gp_store::{GpProxyStore as _, PersistentGpProxyTable, RamGpProxyStore};

    let mut security = RamSecurityStateStore::new();
    let mut gp_store = RamGpProxyStore::new();
    let mut profile = profile();
    let mut device = coordinator_device(&profile);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(CoordinatorApp::<_, _, _, _, _, _, _, NoObserver>::new(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        &POLICY,
        parts,
    ));
    app.set_green_power_store(&mut gp_store);
    assert_ok!(block_on(app.initialize()));
    assert_ok!(app.node_mut().device_mut().gp_proxy_mut().restore(proxy::Entry::new(GpdId::SrcId(0x1234_5678))));
    assert_eq!(app.node().device().gp_proxy().entries().len(), 1);

    assert_ok!(app.clear_gp_proxy_table());
    assert_eq!(app.node().device().gp_proxy().entries(), []);
    assert!(app.parts().diagnostics.events.iter().any(|event| matches!(event, DiagnosticEvent::GpProxyTableCleared)));
    drop(app);
    let mut reloaded = PersistentGpProxyTable::default();
    assert!(assert_ok!(gp_store.load_into(&mut reloaded)));
    assert!(reloaded.is_empty());
}

#[test]
fn coordinator_frontend_forms_then_restarts_the_same_persisted_pan() {
    let mut security = RamSecurityStateStore::new();

    {
        let mut stale_children = PersistentChildTable::new(EXTENDED_PAN_ID);
        assert_ok!(
            stale_children.push(
                PersistentChild::new([0x77; 8], 0x6789)
                    .with_rx_on_when_idle(false)
                    .with_security_capable(true)
                    .with_is_router(false)
                    .with_end_device_timeout(8)
                    .with_removal_pending(false)
                    .with_removal_attempts(0)
                    .with_reassignment_address(None)
                    .with_departure_pending(false)
            )
        );
        let mut test_profile = profile();
        let mut device = coordinator_device(&test_profile);
        let node = node::Node::new(&mut device, &mut security, &mut test_profile);
        let parts =
            RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default());
        let mut app = assert_ok!(CoordinatorApp::<_, _, _, _, _, _, _, NoObserver>::new(
            node,
            PersistentChildren::new(CountingChildStore::with_table(stale_children)),
            &POLICY,
            parts,
        ))
        .with_test_gp_store();

        assert_ok!(block_on(app.initialize()));
        assert_eq!(app.node().device().device_type(), DeviceType::Coordinator);
        assert_eq!(app.node().device().short_address(), 0x0000);
        assert_eq!(app.node().device().channel(), 15);
        assert_eq!(app.children().store().stores, 1);
        assert!(assert_some!(app.children().store().table.as_ref()).is_empty());
        assert!(app.parts().status.events.iter().any(|status| {
            matches!(status, RouterStatus::Online {
                archetype:     NodeArchetype::Coordinator,
                short_address: 0,
                identifying:   _,
            })
        }));
    };

    let formed = assert_some!(assert_ok!(security.load()));
    assert!(formed.commissioned);
    let formed_key = formed.network_key;
    let formed_pan = formed.pan_id;
    let formed_epid = formed.extended_pan_id;

    {
        let mut profile = profile();
        let mut device = coordinator_device(&profile);
        let node = node::Node::new(&mut device, &mut security, &mut profile);
        let parts = RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics);
        let mut app = assert_ok!(CoordinatorApp::<_, _, _, _, _, _, _, NoObserver>::new(
            node,
            PersistentChildren::new(CountingChildStore::with_table(PersistentChildTable::default())),
            &POLICY,
            parts,
        ))
        .with_test_gp_store();

        assert_ok!(block_on(app.initialize()));
        assert_eq!(app.node().device().short_address(), 0x0000);
        assert_eq!(app.node().device().pan_id(), formed_pan);
        assert_eq!(app.node().device().channel(), formed.channel);
    };

    let restarted = assert_some!(assert_ok!(security.load()));
    assert_eq!(restarted.pan_id, formed_pan);
    assert_eq!(restarted.extended_pan_id, formed_epid);
    assert_eq!(restarted.network_key, formed_key);
    assert!(restarted.global_counter_limit >= formed.global_counter_limit);
}

#[cfg(feature = "trust-center")]
#[test]
fn trust_center_coordinator_constructed_in_place_initializes_and_persists() {
    let mut security = RamSecurityStateStore::new();
    let mut profile = profile();
    let mut device = coordinator_device(&profile);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut storage = Box::new(MaybeUninit::uninit());
    let app = assert_ok!(TrustCenterCoordinatorApp::new_with_aps_tables_into(
        poisoned(&mut storage),
        node,
        PersistentChildren::new(CountingChildStore::default()),
        NoApsTables,
        RamTrustCenterDeviceStore::new(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ));
    #[cfg(feature = "green-power")]
    app.set_green_power_store(leaked_gp_store());
    assert!(!app.trust_center().is_initialized());

    assert_ok!(block_on(app.initialize()));
    assert!(app.node().device().is_joined());
    assert!(app.trust_center().is_initialized());
    let epid = app.node().device().bdb().zdo().nwk().nib().extended_pan_id;
    assert!(assert_some!(assert_ok!(app.trust_center_mut().store_mut().load())).matches_network(&epid));
    assert_ok!(block_on(app.step()));
    assert!(app.trust_center().is_initialized());
    // The app owns stores and borrows the device: drop it in place.
    // SAFETY: `new_with_aps_tables_into` initialized `storage` (it returned
    // `Ok`), and the app it handed out is not used after this point.
    unsafe {
        storage.assume_init_drop();
    }
}

#[cfg(feature = "trust-center")]
#[test]
fn trust_center_factory_reset_is_cross_journal_crash_safe() {
    let mut security = RamSecurityStateStore::new();
    let mut trust_center_store = RamTrustCenterDeviceStore::new();
    let mut stale_trust_center = PersistentTrustCenterState::new([0xA5; 8]);
    assert_ok!(stale_trust_center.allow_application_key_request([0x31; 8], [0x32; 8]));
    assert_ok!(trust_center_store.store(&stale_trust_center));
    let mut profile = profile();
    let mut device = coordinator_device(&profile);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        trust_center_store,
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert!(app.node().device().is_joined());
    assert!(app.trust_center().is_initialized());
    let first_epid = app.node().device().bdb().zdo().nwk().nib().extended_pan_id;
    let initialized_tc = assert_some!(assert_ok!(app.trust_center_mut().store_mut().load()));
    assert!(initialized_tc.matches_network(&first_epid));
    assert_eq!(initialized_tc.application_key_requests(), []);

    app.node_mut().device_mut().user_action(UserAction::FactoryReset);
    let events = assert_ok!(block_on(app.step()));
    assert!(matches!(events.tick, Some(StackEvent::Left)));
    assert!(!app.node().device().is_joined());
    assert!(!app.trust_center().is_initialized());
    assert!(
        !assert_some!(assert_ok!(app.node_mut().load_security_state())).commissioned,
        "factory-new security must commit before auxiliary stores are cleared"
    );
    assert!(assert_ok!(app.trust_center_mut().store_mut().load()).is_none());

    assert_ok!(block_on(app.step()));
    assert!(app.node().device().is_joined());
    assert!(app.trust_center().is_initialized());
    let second_epid = app.node().device().bdb().zdo().nwk().nib().extended_pan_id;
    assert!(assert_some!(assert_ok!(app.trust_center_mut().store_mut().load())).matches_network(&second_epid));
}

#[cfg(feature = "trust-center")]
#[test]
fn trust_center_replay_floor_is_reapplied_after_restoring_device_keys() {
    const CHILD_IEEE: [u8; 8] = [0x80; 8];
    const CHILD_KEY: [u8; 16] = [0x90; 16];
    const REPLAY_FLOOR: u32 = 23;

    let mut trust_center_store = FaultTrustCenterStore::default();
    let mut security = RamSecurityStateStore::new();
    assert_ok!(security.store(&commissioned_coordinator_state()));

    provision_trust_center_keys(&mut security, &trust_center_store, &[(CHILD_IEEE, CHILD_KEY)]);

    // Power cut after the security journal commits 23, but before the next
    // TC checkpoint: the independent TC snapshot still contains only 17.
    let mut checkpoint = assert_some!(trust_center_store.state());
    let stored = assert_some!(checkpoint.device_mut(&CHILD_IEEE));
    stored.incoming_frame_counter = 17;
    stored.incoming_frame_counter_valid = true;
    assert_ok!(trust_center_store.store(&checkpoint));
    let replay = PersistentReplayCounter::Aps(ApsReplayCounter::from_verified(
        ApsKeyOrigin::KeyPair { partner: CHILD_IEEE, key_type: ApsKeyType::TrustCenterLinkKey },
        CHILD_IEEE,
        &CHILD_KEY,
        REPLAY_FLOOR,
    ));
    assert_ok!(security.commit_replay_counter(replay));

    // Arm the fault only when TC restore starts, not during the earlier
    // NWK/APS-table restores. Thus the failure occurs with live TC keys but
    // before their replay floors have been re-applied.
    let fail = Rc::new(Cell::new(false));
    let mut failing_security =
        FailingApsReplayStore { inner: security, fail_replay_visit: Some(Rc::clone(&fail)), ..Default::default() };
    let mut rebooted_profile = profile();
    let mut rebooted_device = coordinator_device(&rebooted_profile);
    let rebooted_node = node::Node::new(&mut rebooted_device, &mut failing_security, &mut rebooted_profile);
    let mut rebooted = assert_ok!(TrustCenterCoordinatorApp::new(
        rebooted_node,
        PersistentChildren::new(CountingChildStore::default()),
        ArmReplayFailure { armed: true, fail: Rc::clone(&fail), inner: trust_center_store },
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    let initialized = block_on(rebooted.initialize());
    assert!(
        matches!(
            initialized,
            Err(RouterAppError::TrustCenter(trust_center_runtime::Error::Persistence(security_store::Error::Hardware)))
        ),
        "the replay restore failure is not reported: {initialized:?}"
    );
    assert!(!rebooted.trust_center().is_initialized());
    let mac = rebooted.node_mut().device_mut().mac_mut();
    mac.clear_tx_history();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(request_key_indication(CHILD_IEEE, CHILD_KEY, (1, REPLAY_FLOOR, 100)));
    let blocked = block_on(rebooted.step()).map(|events| events.incoming);
    assert!(
        matches!(
            blocked,
            Err(RouterAppError::TrustCenter(trust_center_runtime::Error::Persistence(security_store::Error::Hardware)))
        ),
        "the step does not retry the failed replay restore: {blocked:?}"
    );
    assert!(!rebooted.trust_center().is_initialized());
    assert!(
        rebooted.node().device().mac().tx_history().is_empty(),
        "failed replay restore must block RX/ACKs and all TC retries"
    );
    rebooted.trust_center_mut().store_mut().armed = false;
    fail.set(false);
    let recovered_events = assert_ok!(block_on(rebooted.step()));
    assert!(rebooted.trust_center().is_initialized());
    assert!(
        !recovered_events.iter().any(|event| matches!(event, StackEvent::ApsSecurityIndication(_))),
        "APS counter 23 inside a fresh NWK envelope must still be rejected"
    );

    let restored =
        assert_some!(rebooted.node().device().aps().security().find_key(&CHILD_IEEE, ApsKeyType::TrustCenterLinkKey));
    assert!(restored.incoming_frame_counter_valid);
    assert_eq!(restored.incoming_frame_counter, REPLAY_FLOOR);
    assert!(!rebooted.node().device().aps().security().check_frame_counter(
        &CHILD_IEEE,
        ApsKeyType::TrustCenterLinkKey,
        REPLAY_FLOOR
    ));
    rebooted.node_mut().device_mut().mac_mut().enqueue_rx(request_key_indication(
        CHILD_IEEE,
        CHILD_KEY,
        (2, REPLAY_FLOOR.strict_add(1), 101),
    ));
    let accepted_events = assert_ok!(block_on(rebooted.step()));
    assert!(
        accepted_events.iter().any(|event| matches!(event, StackEvent::ApsSecurityIndication(_))),
        "the next authenticated APS counter must be accepted after recovery"
    );
    assert_eq!(
        assert_some!(rebooted.node().device().aps().security().find_key(&CHILD_IEEE, ApsKeyType::TrustCenterLinkKey))
            .incoming_frame_counter,
        REPLAY_FLOOR.strict_add(1)
    );
}

#[cfg(feature = "trust-center")]
#[test]
fn trust_center_local_device_left_store_failure_requeues_before_child_cleanup() {
    const CHILD_IEEE: [u8; 8] = [0x81; 8];
    const CHILD_SHORT: u16 = 0x4181;
    // With `ncp-capacity` a departed device holding a secret key stays in
    // the journal with it (zigbee-runtime trust_center_runtime, "Departed
    // devices"); this test is about the revocation, which a device on the
    // default global key gets in every build.
    #[cfg(feature = "ncp-capacity")]
    const CHILD_KEY: [u8; 16] = *b"ZigBeeAlliance09";
    #[cfg(not(feature = "ncp-capacity"))]
    const CHILD_KEY: [u8; 16] = [0x91; 16];

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let trust_center_store = FaultTrustCenterStore::default();
    let mut security = RamSecurityStateStore::new();
    assert_ok!(security.store(&commissioned_coordinator_state()));
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        trust_center_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert_ok!(app.provision_trust_center_link_key(CHILD_IEEE, CHILD_KEY));
    trust_center_store.fail_next_store();
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        190,
        child_leave_frame_to(CHILD_SHORT, CHILD_IEEE, ShortAddress::COORDINATOR, 81),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(CHILD_SHORT)),
    ));
    mac.clear_tx_history();

    assert!(matches!(
        block_on(app.step()),
        Err(RouterAppError::TrustCenter(trust_center_runtime::Error::Store(trust_center_store::Error::Hardware)))
    ));
    assert!(
        assert_some!(child_store.table()).pending_departure().is_some(),
        "a failed TC commit must retain the local child departure journal"
    );
    assert!(
        assert_some!(trust_center_store.state()).device(&CHILD_IEEE).is_some(),
        "the failed DeviceLeft store must leave the durable TC device intact"
    );
    assert!(
        outbound_unacked_aps_command_counters(app.node().device().mac(), ApsCommandId::UpdateDevice).is_empty(),
        "the local Trust Center must never send Update-Device to itself"
    );

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert!(assert_some!(child_store.table()).pending_departure().is_none());
    assert!(
        assert_some!(trust_center_store.state()).device(&CHILD_IEEE).is_none(),
        "the regenerated local indication must retry and durably revoke the device"
    );
    drop(app);
    assert_eq!(
        nwk_replay_count(&mut security),
        0,
        "revoking the departed child must tombstone its durable NWK replay domain"
    );
}

#[cfg(feature = "trust-center")]
#[test]
fn trust_center_device_left_replay_failure_retries_ack_after_tc_commit() {
    const PARENT_IEEE: [u8; 8] = [0x82; 8];
    const PARENT_SHORT: u16 = 0x4282;
    const PARENT_KEY: [u8; 16] = [0x92; 16];
    const DEPARTED_IEEE: [u8; 8] = [0x83; 8];
    const DEPARTED_SHORT: u16 = 0x4383;
    // With `ncp-capacity` a departed device holding a secret key stays in
    // the journal with it (zigbee-runtime trust_center_runtime, "Departed
    // devices"); this test is about the revocation, which a device on the
    // default global key gets in every build.
    #[cfg(feature = "ncp-capacity")]
    const DEPARTED_KEY: [u8; 16] = *b"ZigBeeAlliance09";
    #[cfg(not(feature = "ncp-capacity"))]
    const DEPARTED_KEY: [u8; 16] = [0x93; 16];

    let mut children = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(children.push(persistent_child(PARENT_IEEE, PARENT_SHORT, true)));
    let trust_center_store = FaultTrustCenterStore::default();
    let mut security =
        FailingApsReplayStore { inner: RamSecurityStateStore::new(), fail_next_aps_replay: true, ..Default::default() };
    assert_ok!(security.store(&commissioned_coordinator_state()));
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(children)),
        trust_center_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert_ok!(app.provision_trust_center_link_key(PARENT_IEEE, PARENT_KEY));
    assert_ok!(app.provision_trust_center_link_key(DEPARTED_IEEE, DEPARTED_KEY));
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        210,
        update_device_frame(
            ShortAddress::new(PARENT_SHORT),
            PARENT_IEEE,
            PARENT_KEY,
            DEPARTED_IEEE,
            ShortAddress::new(DEPARTED_SHORT),
            82,
            ApsUpdateDeviceStatus::DeviceLeft,
        ),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(PARENT_SHORT)),
    ));
    mac.clear_tx_history();

    assert!(matches!(
        block_on(app.step()),
        Err(RouterAppError::Node(node::Error::Persistence(security_store::Error::Hardware)))
    ));
    assert!(
        assert_some!(trust_center_store.state()).device(&DEPARTED_IEEE).is_none(),
        "the TC DeviceLeft mutation commits before APS replay persistence"
    );
    assert_eq!(
        outbound_aps_ack_count(app.node().device().mac()),
        0,
        "the APS ACK must remain blocked while replay persistence fails"
    );
    assert!(app.node().device().security_indication_persistence_pending());

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 1);
    assert!(!app.node().device().security_indication_persistence_pending());
    drop(app);
    assert_eq!(aps_replay_count(&mut security), 1);
}

/// The strict policy (`trust_center_admit_secured_rejoins` off): a
/// secured rejoin of a device the Trust Center does not know is denied.
/// The default admits it (it proved the network key), as `EmberZNet` does.
#[cfg(feature = "trust-center")]
#[test]
fn trust_center_app_handles_repeated_device_left_and_denied_unknown_secured_rejoin() {
    const PARENT: [u8; 8] = [0x82; 8];
    const PARENT_SHORT: u16 = 0x4282;
    const PARENT_KEY: [u8; 16] = [0x5A; 16];
    const DEPARTED: [u8; 8] = [0x83; 8];
    // With `ncp-capacity` a departed device holding a secret key stays in
    // the journal with it (zigbee-runtime trust_center_runtime, "Departed
    // devices"); this test is about the revocation, which a device on the
    // default global key gets in every build.
    #[cfg(feature = "ncp-capacity")]
    const DEPARTED_KEY: [u8; 16] = *b"ZigBeeAlliance09";
    #[cfg(not(feature = "ncp-capacity"))]
    const DEPARTED_KEY: [u8; 16] = [0x93; 16];
    let mut tc_store = FaultTrustCenterStore::default();
    let mut security = RamSecurityStateStore::new();
    assert_ok!(security.store(&commissioned_coordinator_state()));
    provision_trust_center_keys(&mut security, &tc_store, &[(PARENT, PARENT_KEY), (DEPARTED, DEPARTED_KEY)]);
    let mut snapshot = assert_some!(tc_store.state());
    let parent = &mut assert_some!(snapshot.device_mut(&PARENT)).device;
    parent.parent_address = LOCAL_IEEE;
    parent.short_address = ShortAddress::new(PARENT_SHORT);
    assert_ok!(tc_store.store(&snapshot));
    let mut children = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(children.push(persistent_child(PARENT, PARENT_SHORT, true)));

    let mut profile = profile();
    let mut device = coordinator_device(&profile);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(children)),
        tc_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    app.node_mut().device_mut().bdb_mut().attributes_mut().trust_center_admit_secured_rejoins = false;
    app.node_mut().device_mut().mac_mut().clear_tx_history();
    for (counter, status) in (1_u32..).zip([
        ApsUpdateDeviceStatus::DeviceLeft, // revoke the existing device
        ApsUpdateDeviceStatus::DeviceLeft, // no longer in either TC table
        ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin,
        ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin,
        ApsUpdateDeviceStatus::DeviceLeft, // parent confirms the rejection
    ]) {
        let mac = app.node_mut().device_mut().mac_mut();
        mac.set_rx_delay_us(0);
        mac.enqueue_rx(McpsDataIndication::new(
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
            220,
            update_device_frame(
                ShortAddress::new(PARENT_SHORT),
                PARENT,
                PARENT_KEY,
                DEPARTED,
                ShortAddress::new(0x4383),
                counter,
                status,
            ),
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(PARENT_SHORT)),
        ));
        let events = assert_ok!(block_on(app.step()), "authenticated policy denial is not a fatal error");
        assert!(events.iter().any(|event| matches!(event, StackEvent::ApsSecurityIndication(_))));
        assert!(app.trust_center().table().device(&DEPARTED).is_none());
        assert!(assert_some!(tc_store.state()).device(&DEPARTED).is_none());
        assert_eq!(assert_some!(tc_store.state()).pending_unknown_removals(), []);
    }
    assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 5);
    assert_eq!(
        outbound_aps_command_counters(app.node().device().mac(), ApsCommandId::RemoveDevice, false).len(),
        2,
        "each denied rejoin submits a removal without waiting for an APS ACK",
    );
}

#[cfg(feature = "trust-center")]
#[test]
fn remote_device_announce_closes_initial_key_intent_through_the_receive_path() {
    const PARENT: [u8; 8] = [0x82; 8];
    const PARENT_SHORT: u16 = 0x4282;
    const CHILD: [u8; 8] = [0x83; 8];
    const CHILD_SHORT: u16 = 0x4383;
    let mut tc_store = FaultTrustCenterStore::default();
    let mut security = RamSecurityStateStore::new();
    assert_ok!(security.store(&commissioned_coordinator_state()));
    provision_trust_center_keys(&mut security, &tc_store, &[(PARENT, [0x5A; 16]), (CHILD, [0x6A; 16])]);
    let mut snapshot = assert_some!(tc_store.state());
    let parent = &mut assert_some!(snapshot.device_mut(&PARENT)).device;
    parent.parent_address = LOCAL_IEEE;
    parent.short_address = ShortAddress::new(PARENT_SHORT);
    let child = assert_some!(snapshot.device_mut(&CHILD));
    child.device.parent_address = PARENT;
    child.device.short_address = ShortAddress::new(CHILD_SHORT);
    child.network_key_pending = true;
    assert_ok!(tc_store.store(&snapshot));
    let mut children = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(children.push(persistent_child(PARENT, PARENT_SHORT, true)));
    let mut profile = profile();
    let mut device = coordinator_device(&profile);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(children)),
        tc_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));

    for (counter, announced_short) in (1_u32..).zip([PARENT_SHORT, CHILD_SHORT]) {
        let frame = device_announce_frame(ShortAddress::new(CHILD_SHORT), PARENT, announced_short, CHILD, counter);
        let mac = app.node_mut().device_mut().mac_mut();
        mac.set_rx_delay_us(0);
        mac.enqueue_rx(McpsDataIndication::new(
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
            200,
            frame,
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(PARENT_SHORT)),
        ));
        let events = assert_ok!(block_on(app.step()));
        assert_eq!(
            events.iter().any(|event| matches!(event,
                StackEvent::DeviceAnnounced { address, short_address, capabilities: _ }
                    if *address == CHILD && short_address.get() == CHILD_SHORT)),
            counter == 2,
            "only the announcement at the child's own address is reported"
        );
        assert_eq!(
            assert_some!(assert_some!(tc_store.state()).device(&CHILD)).network_key_pending,
            counter == 1,
            "the intent is pending exactly until the child's own announcement"
        );
    }
    assert_eq!(assert_some!(assert_some!(tc_store.state()).device(&CHILD)).is_router, Some(false));
}

#[cfg(feature = "trust-center")]
#[test]
fn trust_center_local_device_left_cleanup_store_failure_retries_cleanup_only() {
    const CHILD_IEEE: [u8; 8] = [0x84; 8];
    const CHILD_SHORT: u16 = 0x4484;
    // With `ncp-capacity` a departed device holding a secret key stays in
    // the journal with it (zigbee-runtime trust_center_runtime, "Departed
    // devices"); this test is about the revocation, which a device on the
    // default global key gets in every build.
    #[cfg(feature = "ncp-capacity")]
    const CHILD_KEY: [u8; 16] = *b"ZigBeeAlliance09";
    #[cfg(not(feature = "ncp-capacity"))]
    const CHILD_KEY: [u8; 16] = [0x94; 16];

    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let trust_center_store = FaultTrustCenterStore::default();
    let mut security = RamSecurityStateStore::new();
    assert_ok!(security.store(&commissioned_coordinator_state()));
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        trust_center_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert_ok!(app.provision_trust_center_link_key(CHILD_IEEE, CHILD_KEY));
    child_store.fail_store_after(1);
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        190,
        child_leave_frame_to(CHILD_SHORT, CHILD_IEEE, ShortAddress::COORDINATOR, 84),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(CHILD_SHORT)),
    ));
    mac.clear_tx_history();

    assert!(matches!(block_on(app.step()), Err(RouterAppError::ChildStore(child_store::Error::Hardware))));
    assert!(
        assert_some!(trust_center_store.state()).device(&CHILD_IEEE).is_none(),
        "child cleanup may fail only after the TC DeviceLeft state is durable"
    );
    assert!(assert_some!(child_store.table()).pending_departure().is_some());
    let trust_center_store_attempts = trust_center_store.store_attempts();

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert!(assert_some!(child_store.table()).pending_departure().is_none());
    assert_eq!(
        trust_center_store.store_attempts(),
        trust_center_store_attempts,
        "cleanup retry must not re-run an already durable TC DeviceLeft mutation"
    );
    drop(app);
    assert_eq!(
        nwk_replay_count(&mut security),
        0,
        "revoking the departed child must tombstone its durable NWK replay domain"
    );
}

/// `ncp-capacity`: the NCP's own child with a secret key leaves. A failed
/// Trust Center store keeps the local departure journal and the device as
/// it was; the retry keeps the device in the journal with its key, its
/// location forgotten (not revoked), and the app commits its departure
/// marker to the security journal.
#[cfg(feature = "ncp-capacity")]
#[test]
fn trust_center_local_departure_of_a_secret_key_child_keeps_it_durably() {
    const CHILD_IEEE: [u8; 8] = [0x85; 8];
    const CHILD_SHORT: u16 = 0x4585;
    const CHILD_KEY: [u8; 16] = [0x95; 16];

    let mut trust_center_store = FaultTrustCenterStore::default();
    let mut security = RamSecurityStateStore::new();
    assert_ok!(security.store(&commissioned_coordinator_state()));
    provision_trust_center_keys(&mut security, &trust_center_store, &[(CHILD_IEEE, CHILD_KEY)]);
    let mut snapshot = assert_some!(trust_center_store.state());
    let child = &mut assert_some!(snapshot.device_mut(&CHILD_IEEE)).device;
    child.parent_address = LOCAL_IEEE;
    child.short_address = ShortAddress::new(CHILD_SHORT);
    assert_ok!(trust_center_store.store(&snapshot));
    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        trust_center_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    trust_center_store.fail_next_store();
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        190,
        child_leave_frame_to(CHILD_SHORT, CHILD_IEEE, ShortAddress::COORDINATOR, 85),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(CHILD_SHORT)),
    ));

    assert!(matches!(
        block_on(app.step()),
        Err(RouterAppError::TrustCenter(trust_center_runtime::Error::Store(trust_center_store::Error::Hardware)))
    ));
    assert!(assert_some!(child_store.table()).pending_departure().is_some(), "the departure journal is kept");
    let unchanged = *assert_some!(assert_some!(trust_center_store.state()).device(&CHILD_IEEE));
    assert_eq!(unchanged.device.parent_address, LOCAL_IEEE, "the failed store changed nothing durable");

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert!(assert_some!(child_store.table()).pending_departure().is_none());
    let kept = *assert_some!(assert_some!(trust_center_store.state()).device(&CHILD_IEEE));
    assert_eq!(
        (kept.device.link_key, kept.device.parent_address, kept.device.short_address.get()),
        (CHILD_KEY, [0; 8], 0xFFFF),
        "kept with its key, its location forgotten"
    );
    assert!(!kept.removal_pending);
    let mut markers = Vec::new();
    assert_ok!(security.visit_departed_keys(&mut |departed| markers.push(departed)));
    assert_eq!(markers.len(), 1);
    assert_eq!(markers.first().map(|departed| departed.address), Some(CHILD_IEEE));
}

/// The host's request to remove a current child of the coordinator (its
/// `Mgmt_Leave_req` to the coordinator) stages the durable removal: the
/// child table journals it at once, so a reset before the child answers
/// still evicts it. A second request for it, and one for a device that is
/// not a child, stage nothing.
#[cfg(feature = "trust-center")]
#[test]
fn trust_center_host_request_stages_the_durable_removal_of_a_child() {
    const CHILD_IEEE: [u8; 8] = [0x88; 8];
    const CHILD_SHORT: u16 = 0x4588;
    const STRANGER_IEEE: [u8; 8] = [0x89; 8];

    let trust_center_store = FaultTrustCenterStore::default();
    let mut security = RamSecurityStateStore::new();
    assert_ok!(security.store(&commissioned_coordinator_state()));
    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, false)));
    let child_store = FaultChildStore::with_table(table);
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        trust_center_store,
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    assert!(assert_some!(child_store.table()).pending_removal().is_none());

    assert_eq!(app.stage_child_removal(&STRANGER_IEEE), Ok(false), "not a child");
    assert!(assert_some!(child_store.table()).pending_removal().is_none());
    assert_eq!(app.stage_child_removal(&CHILD_IEEE), Ok(true));
    let staged = assert_some!(assert_some!(child_store.table()).pending_removal()).ieee_address;
    assert_eq!(staged, CHILD_IEEE, "journalled before the child is asked to leave");
    assert_eq!(app.stage_child_removal(&CHILD_IEEE), Ok(false), "staged already");
}

/// `ncp-capacity`: the keep-path counterpart of
/// `trust_center_device_left_replay_failure_retries_ack_after_tc_commit`. A
/// router reports under its own key that a device with a secret key left,
/// and the APS replay floor (or the departure marker) commit fails. The Trust
/// Center journal already keeps the device with its key, its location
/// forgotten; the indication's durable commit stays open, so the retry
/// commits the marker exactly once, then the replay floor, and sends the APS
/// ACK once. The device's APS key stays installed, and the APS layer takes
/// frames again (a later report from the router is handled).
#[cfg(feature = "ncp-capacity")]
#[test]
fn trust_center_device_left_replay_or_marker_failure_keeps_a_secret_key_and_retries() {
    const PARENT_IEEE: [u8; 8] = [0x86; 8];
    const PARENT_SHORT: u16 = 0x4286;
    const PARENT_KEY: [u8; 16] = [0x96; 16];
    const DEPARTED_IEEE: [u8; 8] = [0x87; 8];
    const DEPARTED_SHORT: u16 = 0x4387;
    const DEPARTED_KEY: [u8; 16] = [0x97; 16];

    for fail_marker in [false, true] {
        let mut trust_center_store = FaultTrustCenterStore::default();
        let mut ram = RamSecurityStateStore::new();
        assert_ok!(ram.store(&commissioned_coordinator_state()));
        provision_trust_center_keys(&mut ram, &trust_center_store, &[
            (PARENT_IEEE, PARENT_KEY),
            (DEPARTED_IEEE, DEPARTED_KEY),
        ]);
        let mut snapshot = assert_some!(trust_center_store.state());
        let parent = &mut assert_some!(snapshot.device_mut(&PARENT_IEEE)).device;
        parent.parent_address = LOCAL_IEEE;
        parent.short_address = ShortAddress::new(PARENT_SHORT);
        let departing = &mut assert_some!(snapshot.device_mut(&DEPARTED_IEEE)).device;
        departing.parent_address = PARENT_IEEE;
        departing.short_address = ShortAddress::new(DEPARTED_SHORT);
        assert_ok!(trust_center_store.store(&snapshot));
        let mut children = PersistentChildTable::new(EXTENDED_PAN_ID);
        assert_ok!(children.push(persistent_child(PARENT_IEEE, PARENT_SHORT, true)));
        let mut security = FailingApsReplayStore {
            inner: ram,
            fail_next_aps_replay: !fail_marker,
            fail_next_departed: fail_marker,
            ..Default::default()
        };
        let mut test_profile = profile();
        let mut device = coordinator_device(&test_profile);
        let node = node::Node::new(&mut device, &mut security, &mut test_profile);
        let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
            node,
            PersistentChildren::new(CountingChildStore::with_table(children)),
            trust_center_store.clone(),
            &POLICY,
            RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
        ))
        .with_test_gp_store();
        assert_ok!(block_on(app.initialize()));
        let report = |counter| {
            update_device_frame(
                ShortAddress::new(PARENT_SHORT),
                PARENT_IEEE,
                PARENT_KEY,
                DEPARTED_IEEE,
                ShortAddress::new(DEPARTED_SHORT),
                counter,
                ApsUpdateDeviceStatus::DeviceLeft,
            )
        };
        queue_from(app.node_mut().device_mut().mac_mut(), PARENT_SHORT, report(86));
        app.node_mut().device_mut().mac_mut().clear_tx_history();

        assert!(
            matches!(
                block_on(app.step()),
                Err(RouterAppError::Node(node::Error::Persistence(security_store::Error::Hardware)))
            ),
            "fail_marker {fail_marker}"
        );
        let kept = *assert_some!(assert_some!(trust_center_store.state()).device(&DEPARTED_IEEE));
        assert_eq!(
            (kept.device.link_key, kept.device.parent_address, kept.device.short_address.get()),
            (DEPARTED_KEY, [0; 8], 0xFFFF),
            "the TC journal keeps the device before the failed commit (fail_marker {fail_marker})"
        );
        assert!(!kept.removal_pending);
        if !fail_marker {
            assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 0, "the ACK waits for the replay floor");
        }

        app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
        assert_ok!(block_on(app.step()));
        assert_ok!(block_on(app.step()));
        assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 1, "fail_marker {fail_marker}");
        assert!(!app.node().device().security_indication_persistence_pending(), "fail_marker {fail_marker}");
        // The APS layer takes frames again: the router's next report about
        // the departed device is handled (and changes nothing).
        queue_from(app.node_mut().device_mut().mac_mut(), PARENT_SHORT, report(87));
        let events = assert_ok!(block_on(app.step()));
        app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
        assert!(
            events.iter().any(|event| matches!(event, StackEvent::ApsSecurityIndication(_))),
            "a later frame is dropped (fail_marker {fail_marker})"
        );
        assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 2, "fail_marker {fail_marker}");
        assert_eq!(
            assert_some!(app.node().device().aps().security().find_key(&DEPARTED_IEEE, ApsKeyType::TrustCenterLinkKey))
                .key,
            DEPARTED_KEY,
            "the kept device's APS key stays installed"
        );
        drop(app);
        assert_eq!(security.departed_commits, 1, "the marker is committed exactly once (fail_marker {fail_marker})");
        let mut markers = Vec::new();
        assert_ok!(security.visit_departed_keys(&mut |departed| markers.push(departed.address)));
        assert_eq!(markers, [DEPARTED_IEEE]);
        assert_eq!(aps_replay_count(&mut security), 1);
    }
}

/// A router's Update-Device whose Trust Center store fails is abandoned,
/// not left open: no replay floor, no APS ACK, and the APS layer takes frames
/// again at once. The router's APS retry (the same APS counter and APS frame
/// counter in a new NWK frame) is then accepted and applied once, and
/// acknowledged once. Left open, the APS layer dropped every later frame
/// until a reboot while every step succeeded.
#[cfg(feature = "trust-center")]
#[test]
fn trust_center_store_failure_abandons_the_update_device_for_the_routers_retry() {
    const PARENT_IEEE: [u8; 8] = [0x8B; 8];
    const PARENT_SHORT: u16 = 0x428B;
    const PARENT_KEY: [u8; 16] = [0x9B; 16];
    const DEPARTED_IEEE: [u8; 8] = [0x8C; 8];
    const DEPARTED_SHORT: u16 = 0x438C;
    const APS_COUNTER: u32 = 0x8C;

    let mut trust_center_store = FaultTrustCenterStore::default();
    let mut ram = RamSecurityStateStore::new();
    assert_ok!(ram.store(&commissioned_coordinator_state()));
    provision_trust_center_keys(&mut ram, &trust_center_store, &[
        (PARENT_IEEE, PARENT_KEY),
        (DEPARTED_IEEE, *b"ZigBeeAlliance09"),
    ]);
    let mut snapshot = assert_some!(trust_center_store.state());
    let parent = &mut assert_some!(snapshot.device_mut(&PARENT_IEEE)).device;
    parent.parent_address = LOCAL_IEEE;
    parent.short_address = ShortAddress::new(PARENT_SHORT);
    assert_ok!(trust_center_store.store(&snapshot));
    let mut children = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(children.push(persistent_child(PARENT_IEEE, PARENT_SHORT, true)));
    let mut security = FailingApsReplayStore { inner: ram, ..Default::default() };
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(children)),
        trust_center_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    app.node_mut().device_mut().mac_mut().clear_tx_history();
    let mut command = vec![u8::from(ApsCommandId::UpdateDevice)];
    command.extend_from_slice(&DEPARTED_IEEE);
    command.extend_from_slice(&DEPARTED_SHORT.to_le_bytes());
    command.push(u8::from(ApsUpdateDeviceStatus::DeviceLeft));
    let transmission = |nwk_counter: u32| {
        secured_aps_command_frame(
            ShortAddress::new(PARENT_SHORT),
            PARENT_IEEE,
            ShortAddress::COORDINATOR,
            PARENT_KEY,
            (APS_COUNTER.truncate(), APS_COUNTER, nwk_counter),
            &command,
        )
    };
    trust_center_store.fail_next_store();
    queue_from(app.node_mut().device_mut().mac_mut(), PARENT_SHORT, transmission(APS_COUNTER));
    assert!(matches!(
        block_on(app.step()),
        Err(RouterAppError::TrustCenter(trust_center_runtime::Error::Store(trust_center_store::Error::Hardware)))
    ));
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert!(!app.node().device().security_indication_persistence_pending(), "the indication is left open");
    assert!(assert_some!(trust_center_store.state()).device(&DEPARTED_IEEE).is_some(), "nothing was applied");
    assert_ok!(block_on(app.step()));
    assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 0, "an abandoned indication is not acknowledged");
    assert_eq!(aps_replay_count(app.node_mut().device_and_security_store_mut().1), 0, "no replay floor");

    queue_from(app.node_mut().device_mut().mac_mut(), PARENT_SHORT, transmission(APS_COUNTER.strict_add(0x100)));
    let events = assert_ok!(block_on(app.step()));
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert!(
        events.iter().any(|event| matches!(event, StackEvent::ApsSecurityIndication(_))),
        "the router's retry is dropped"
    );
    assert!(
        assert_some!(trust_center_store.state()).device(&DEPARTED_IEEE).is_none(),
        "the retry is applied: the device on the global key is revoked"
    );
    assert_ok!(block_on(app.step()));
    assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 1, "the retry is acknowledged once");
    assert!(!app.node().device().security_indication_persistence_pending());
    drop(app);
    assert_eq!(aps_replay_count(&mut security), 1);
}

/// `ncp-capacity`: the keep-path counterpart of
/// `trust_center_local_device_left_cleanup_store_failure_retries_cleanup_only`.
/// The NCP's own child with a secret key leaves and the child-table cleanup
/// fails after the Trust Center journal kept the device: the retry repeats
/// only the cleanup, the device stays with its key and its location
/// forgotten, and its marker is committed exactly once.
#[cfg(feature = "ncp-capacity")]
#[test]
fn trust_center_local_device_left_cleanup_store_failure_keeps_a_secret_key() {
    const CHILD_IEEE: [u8; 8] = [0x88; 8];
    const CHILD_SHORT: u16 = 0x4488;
    const CHILD_KEY: [u8; 16] = [0x98; 16];

    let mut trust_center_store = FaultTrustCenterStore::default();
    let mut ram = RamSecurityStateStore::new();
    assert_ok!(ram.store(&commissioned_coordinator_state()));
    provision_trust_center_keys(&mut ram, &trust_center_store, &[(CHILD_IEEE, CHILD_KEY)]);
    let mut snapshot = assert_some!(trust_center_store.state());
    let child = &mut assert_some!(snapshot.device_mut(&CHILD_IEEE)).device;
    child.parent_address = LOCAL_IEEE;
    child.short_address = ShortAddress::new(CHILD_SHORT);
    assert_ok!(trust_center_store.store(&snapshot));
    let mut table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(table.push(persistent_child(CHILD_IEEE, CHILD_SHORT, true)));
    let child_store = FaultChildStore::with_table(table);
    let mut security = FailingApsReplayStore { inner: ram, ..Default::default() };
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        trust_center_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    child_store.fail_store_after(1);
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        190,
        child_leave_frame_to(CHILD_SHORT, CHILD_IEEE, ShortAddress::COORDINATOR, 88),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(CHILD_SHORT)),
    ));
    mac.clear_tx_history();

    assert!(matches!(block_on(app.step()), Err(RouterAppError::ChildStore(child_store::Error::Hardware))));
    let kept = *assert_some!(assert_some!(trust_center_store.state()).device(&CHILD_IEEE));
    assert_eq!(
        (kept.device.link_key, kept.device.parent_address, kept.device.short_address.get()),
        (CHILD_KEY, [0; 8], 0xFFFF),
        "child cleanup may fail only after the TC journal kept the device"
    );
    assert!(assert_some!(child_store.table()).pending_departure().is_some());
    let trust_center_store_attempts = trust_center_store.store_attempts();

    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert_ok!(block_on(app.step()));
    assert!(assert_some!(child_store.table()).pending_departure().is_none());
    assert_eq!(
        trust_center_store.store_attempts(),
        trust_center_store_attempts,
        "cleanup retry must not re-run an already durable TC departure"
    );
    let still = *assert_some!(assert_some!(trust_center_store.state()).device(&CHILD_IEEE));
    assert_eq!((still.device.link_key, still.device.parent_address), (CHILD_KEY, [0; 8]));
    assert_eq!(
        assert_some!(app.node().device().aps().security().find_key(&CHILD_IEEE, ApsKeyType::TrustCenterLinkKey)).key,
        CHILD_KEY,
        "the kept device's APS key stays installed"
    );
    drop(app);
    assert_eq!(security.departed_commits, 1, "the marker is committed exactly once");
    let mut markers = Vec::new();
    assert_ok!(security.visit_departed_keys(&mut |departed| markers.push(departed.address)));
    assert_eq!(markers, [CHILD_IEEE]);
}

/// `ncp-capacity`: the keep-path counterpart of
/// `trust_center_app_handles_repeated_device_left_and_denied_unknown_secured_rejoin`.
/// A device with a secret key is reported gone twice by its router under the
/// router's key: kept with its key and marked once, the second report changes
/// nothing. Under the strict policy (`trust_center_admit_secured_rejoins`
/// off, never the NCP's) its secured rejoin is denied with a Remove-Device to
/// the router, which tells the device to leave: the Trust Center then drops
/// it as it drops any device it removes (record, key and marker), and the
/// router's confirmation changes nothing.
#[cfg(feature = "ncp-capacity")]
#[test]
fn trust_center_app_keeps_a_secret_key_across_repeated_device_left_until_a_denied_rejoin() {
    const PARENT: [u8; 8] = [0x89; 8];
    const PARENT_SHORT: u16 = 0x4289;
    // The key `outbound_aps_command_counters` decrypts with.
    const PARENT_KEY: [u8; 16] = [0x5A; 16];
    const DEPARTED: [u8; 8] = [0x8A; 8];
    const DEPARTED_SHORT: u16 = 0x438A;
    const DEPARTED_KEY: [u8; 16] = [0x9A; 16];

    let mut tc_store = FaultTrustCenterStore::default();
    let mut ram = RamSecurityStateStore::new();
    assert_ok!(ram.store(&commissioned_coordinator_state()));
    provision_trust_center_keys(&mut ram, &tc_store, &[(PARENT, PARENT_KEY), (DEPARTED, DEPARTED_KEY)]);
    let mut snapshot = assert_some!(tc_store.state());
    let parent = &mut assert_some!(snapshot.device_mut(&PARENT)).device;
    parent.parent_address = LOCAL_IEEE;
    parent.short_address = ShortAddress::new(PARENT_SHORT);
    let departing = &mut assert_some!(snapshot.device_mut(&DEPARTED)).device;
    departing.parent_address = PARENT;
    departing.short_address = ShortAddress::new(DEPARTED_SHORT);
    assert_ok!(tc_store.store(&snapshot));
    let mut children = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(children.push(persistent_child(PARENT, PARENT_SHORT, true)));
    let mut security = FailingApsReplayStore { inner: ram, ..Default::default() };

    let mut profile = profile();
    let mut device = coordinator_device(&profile);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(children)),
        tc_store.clone(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    app.node_mut().device_mut().bdb_mut().attributes_mut().trust_center_admit_secured_rejoins = false;
    app.node_mut().device_mut().mac_mut().clear_tx_history();
    for (counter, status) in (1_u32..).zip([
        ApsUpdateDeviceStatus::DeviceLeft,                  // keep the device, mark it
        ApsUpdateDeviceStatus::DeviceLeft,                  // already departed: nothing changes
        ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin, // denied by the strict policy
        ApsUpdateDeviceStatus::DeviceLeft,                  // the router confirms the removal
    ]) {
        let mac = app.node_mut().device_mut().mac_mut();
        mac.set_rx_delay_us(0);
        mac.enqueue_rx(McpsDataIndication::new(
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
            220,
            update_device_frame(
                ShortAddress::new(PARENT_SHORT),
                PARENT,
                PARENT_KEY,
                DEPARTED,
                ShortAddress::new(DEPARTED_SHORT),
                counter,
                status,
            ),
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(PARENT_SHORT)),
        ));
        let events = assert_ok!(block_on(app.step()), "authenticated policy denial is not a fatal error");
        assert!(events.iter().any(|event| matches!(event, StackEvent::ApsSecurityIndication(_))));
        let mut markers = Vec::new();
        assert_ok!(
            app.node_mut()
                .device_and_security_store_mut()
                .1
                .visit_departed_keys(&mut |departed| markers.push(departed.address))
        );
        if counter <= 2 {
            let kept = *assert_some!(assert_some!(tc_store.state()).device(&DEPARTED), "{status:?} drops the device");
            assert_eq!(
                (kept.device.link_key, kept.device.parent_address, kept.device.short_address.get()),
                (DEPARTED_KEY, [0; 8], 0xFFFF),
                "{status:?} ({counter})"
            );
            assert!(!kept.removal_pending, "{status:?} ({counter})");
            assert_eq!(assert_some!(app.trust_center().table().device(&DEPARTED)).link_key, DEPARTED_KEY);
            assert_eq!(markers, [DEPARTED], "{status:?} ({counter})");
        } else {
            assert!(app.trust_center().table().device(&DEPARTED).is_none(), "{status:?} ({counter})");
            assert!(assert_some!(tc_store.state()).device(&DEPARTED).is_none(), "{status:?} ({counter})");
            assert_eq!(assert_some!(tc_store.state()).pending_unknown_removals(), []);
            assert!(markers.is_empty(), "a removed device keeps its marker: {markers:?}");
        }
    }
    assert_eq!(outbound_aps_ack_count(app.node().device().mac()), 4);
    assert_eq!(
        outbound_aps_command_counters(app.node().device().mac(), ApsCommandId::RemoveDevice, false).len(),
        1,
        "the denied rejoin submits one removal to the router"
    );
    drop(app);
    assert_eq!(security.departed_commits, 1, "the repeated departure marks it once");
}

#[cfg(feature = "trust-center")]
#[test]
fn trust_center_app_commits_and_completes_network_key_rotation_in_order() {
    let mut security = RamSecurityStateStore::new();
    let mut profile = profile();
    let mut device = coordinator_device(&profile);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(CountingChildStore::default()),
        RamTrustCenterDeviceStore::new(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    let old_sequence = assert_some!(app.node().device().bdb().zdo().nwk().security().active_key()).seq_number;
    app.node_mut().device_mut().mac_mut().clear_tx_history();

    assert_ok!(block_on(app.request_network_key_rotation()));
    let prepared_security = assert_some!(assert_ok!(app.node_mut().load_security_state()));
    assert!(prepared_security.staged_network_key_present);
    assert_eq!(prepared_security.staged_key_sequence, old_sequence.wrapping_add(1));
    assert!(app.trust_center().network_key_rotation().is_some());
    assert!(app.node().device().mac().tx_history().is_empty());

    assert_ok!(block_on(app.step()));
    assert!(app.trust_center().network_key_rotation().is_none());
    assert_eq!(app.node().device().mac().tx_history().len(), 2);
    let nwk = app.node().device().bdb().zdo().nwk();
    assert_eq!(assert_some!(nwk.security().active_key()).seq_number, old_sequence.wrapping_add(1));
    assert_eq!(nwk.nib().active_key_seq_number, old_sequence.wrapping_add(1));
    let committed_security = assert_some!(assert_ok!(app.node_mut().load_security_state()));
    assert_eq!(committed_security.key_sequence, old_sequence.wrapping_add(1));
    assert!(committed_security.staged_network_key_present);
    assert_eq!(committed_security.staged_key_sequence, old_sequence);
    assert!(committed_security.secondary_network_key_is_previous);
}

#[cfg(feature = "trust-center")]
#[test]
fn network_key_rotation_retains_previous_key_and_recovers_failed_replacement() {
    let mut security = FailingApsReplayStore::default();
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let mut app = assert_ok!(counting_trust_center(
        &mut device,
        &mut security,
        &mut test_profile,
        RamTrustCenterDeviceStore::new()
    ));

    assert_ok!(block_on(app.initialize()));
    let old_key = assert_some!(app.node().device().bdb().zdo().nwk().security().active_key()).clone();
    let old_replay =
        PersistentReplayCounter::Nwk(NwkReplayCounter::from_verified([0x91; 8], old_key.seq_number, &old_key.key, 17));
    assert_ok!(app.node_mut().device_and_security_store_mut().1.commit_replay_counter(old_replay));

    assert_ok!(block_on(app.request_network_key_rotation()));
    let staged_key = assert_some!(app.node().device().bdb().zdo().nwk().security().staged_key()).clone();
    let retained_replay = PersistentReplayCounter::Nwk(NwkReplayCounter::from_verified(
        [0x92; 8],
        staged_key.seq_number,
        &staged_key.key,
        19,
    ));
    assert_ok!(app.node_mut().device_and_security_store_mut().1.commit_replay_counter(retained_replay));
    assert_ok!(block_on(app.step()));
    assert!(
        app.trust_center().network_key_rotation().is_none(),
        "rotation completion retains the old key for receive compatibility"
    );
    let retained_after_rotation = replay_counters(app.node_mut().device_and_security_store_mut().1);
    assert!(retained_after_rotation.contains(&old_replay));
    assert!(retained_after_rotation.contains(&retained_replay));
    let durable = assert_some!(assert_ok!(app.node_mut().load_security_state()));
    assert!(
        durable.secondary_network_key_is_previous,
        "the old key remains durable until a subsequent update replaces it"
    );

    let rotated_store = take(app.trust_center_mut().store_mut());
    drop(app);

    let mut rebooted_profile = profile();
    let mut rebooted_device = coordinator_device(&rebooted_profile);
    let mut rebooted =
        assert_ok!(counting_trust_center(&mut rebooted_device, &mut security, &mut rebooted_profile, rotated_store));
    assert_ok!(block_on(rebooted.initialize()));

    assert!(rebooted.trust_center().network_key_rotation().is_none());
    let retained_after_reboot = replay_counters(rebooted.node_mut().device_and_security_store_mut().1);
    assert!(retained_after_reboot.contains(&old_replay));
    assert!(retained_after_reboot.contains(&retained_replay));
    assert_eq!(
        assert_some!(rebooted.node().device().bdb().zdo().nwk().security().active_key()).seq_number,
        staged_key.seq_number
    );

    assert!(block_on(rebooted.request_network_key_rotation()).is_err());
    assert!(rebooted.node().device().aps().nwk().security().staged_key().is_none());
    let broadcast_delay =
        u32::from(rebooted.node().device().aps().nwk().nib().broadcast_delivery_time).strict_mul(1_000_000);
    block_on(rebooted.node_mut().device_mut().mac_mut().delay_micros(broadcast_delay));
    rebooted.node_mut().device_mut().mac_mut().clear_tx_history();
    rebooted.node_mut().device_and_security_store_mut().1.fail_next_tombstone = true;
    assert!(block_on(rebooted.request_network_key_rotation()).is_err());
    assert!(!rebooted.node_mut().device_and_security_store_mut().1.fail_next_tombstone);
    assert!(rebooted.trust_center().network_key_rotation().is_none());
    assert!(rebooted.node().device().mac().tx_history().is_empty());
    let prepared = assert_some!(assert_ok!(rebooted.node_mut().load_security_state()));
    assert!(prepared.staged_network_key_present);
    assert!(!prepared.secondary_network_key_is_previous);
    let retained_after_failure = replay_counters(rebooted.node_mut().device_and_security_store_mut().1);
    assert!(retained_after_failure.contains(&old_replay), "failed tombstone remains recoverable");
    assert!(retained_after_failure.contains(&retained_replay));
    let failed_store = take(rebooted.trust_center_mut().store_mut());
    drop(rebooted);

    let mut recovered_profile = profile();
    let mut recovered_device = coordinator_device(&recovered_profile);
    let mut recovered =
        assert_ok!(counting_trust_center(&mut recovered_device, &mut security, &mut recovered_profile, failed_store));
    assert_ok!(block_on(recovered.initialize()));
    let retained_after_recovery = replay_counters(recovered.node_mut().device_and_security_store_mut().1);
    assert!(!retained_after_recovery.contains(&old_replay));
    assert!(retained_after_recovery.contains(&retained_replay));
    assert_ok!(block_on(recovered.step()));
    assert!(recovered.trust_center().network_key_rotation().is_none());
    assert_eq!(
        assert_some!(recovered.node().device().aps().nwk().security().active_key()).seq_number,
        staged_key.seq_number.wrapping_add(1)
    );
}

#[cfg(feature = "trust-center")]
#[test]
fn network_key_rotation_rearms_own_sleepy_child_and_honors_profile_window() {
    const CHILD: [u8; 8] = [0x76; 8];
    const SHORT: u16 = 0x4376;
    const MAX_POLL_US: u32 = 20_000_000;
    let mut children = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(children.push(persistent_child(CHILD, SHORT, false)));
    let child_store = FaultChildStore::with_table(children);
    let mut security = RamSecurityStateStore::new();
    assert_ok!(security.store(&commissioned_coordinator_state()));
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    assert_ok!(device.set_network_key_forwarding_max_poll_interval_us(MAX_POLL_US));
    let node = node::Node::new(&mut device, &mut security, &mut test_profile);
    let mut app = assert_ok!(TrustCenterCoordinatorApp::new(
        node,
        PersistentChildren::new(child_store.clone()),
        RamTrustCenterDeviceStore::new(),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    app.node_mut().device_mut().mac_mut().clear_tx_history();
    assert_ok!(block_on(app.request_network_key_rotation()));
    let prepared = assert_some!(assert_ok!(app.node_mut().load_security_state()));
    assert!(prepared.network_key_forwarding_pending);
    let sequence = prepared.staged_key_sequence;
    let kind = IndirectFrameKind::NetworkKeyUpdate(sequence);
    assert!(app.node().device().mac().tx_history().is_empty());
    assert_ok!(block_on(app.step()));
    assert_eq!(
        assert_some!(app.trust_center().network_key_rotation()).phase,
        NetworkKeyRotationPhase::WaitingForPropagation
    );
    assert!(app.node().device().aps().nwk().has_pending_indirect_kind(ShortAddress::new(SHORT), kind));
    let tc_store = take(app.trust_center_mut().store_mut());
    drop(app);

    let mut rebooted_profile = profile();
    let mut rebooted_device = coordinator_device(&rebooted_profile);
    assert_ok!(rebooted_device.set_network_key_forwarding_max_poll_interval_us(MAX_POLL_US));
    let rebooted_node = node::Node::new(&mut rebooted_device, &mut security, &mut rebooted_profile);
    let mut rebooted = assert_ok!(TrustCenterCoordinatorApp::new(
        rebooted_node,
        PersistentChildren::new(child_store),
        tc_store,
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ))
    .with_test_gp_store();
    assert_ok!(block_on(rebooted.initialize()));
    assert_ok!(block_on(rebooted.step()));
    assert!(rebooted.node().device().aps().nwk().has_pending_indirect_kind(ShortAddress::new(SHORT), kind));
    let mac = rebooted.node_mut().device_mut().mac_mut();
    mac.clear_tx_history();
    mac.enqueue_command_event(MacCommandEvent::DataRequest(MlmeDataRequestIndication::new(
        None,
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        180,
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT)),
    )));
    assert_ok!(block_on(rebooted.step()));
    assert!(!rebooted.node().device().aps().nwk().has_pending_indirect_kind(ShortAddress::new(SHORT), kind));
    let record = assert_some!(
        rebooted
            .node()
            .device()
            .mac()
            .tx_history()
            .iter()
            .find(|record| record.dst == MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT))),
        "the restored TC must forward the key on its own child's poll"
    );
    let (nwk, payload) = assert_some!(decrypt_outbound_nwk(&record.payload));
    assert_eq!(nwk.src_addr, ShortAddress::COORDINATOR);
    assert_eq!(nwk.dst_addr, ShortAddress::new(SHORT));
    let (aps, header_len) = assert_some!(ApsHeader::parse(&payload));
    assert!(!aps.frame_control.ack_request());
    let command = assert_some!(payload.get(header_len..));
    assert_eq!(command.get(..2), Some([u8::from(ApsCommandId::TransportKey), 0x01].as_slice()));
    assert_eq!(command.get(18), Some(&sequence));
    assert_eq!(command.get(19..27), Some([0; 8].as_slice()));
    assert_eq!(command.get(27..35), Some(LOCAL_IEEE.as_slice()));

    block_on(rebooted.node_mut().device_mut().mac_mut().delay_micros(30_000_000));
    assert_ok!(block_on(rebooted.step()));
    assert_eq!(
        assert_some!(rebooted.trust_center().network_key_rotation()).phase,
        NetworkKeyRotationPhase::WaitingForPropagation
    );
    block_on(rebooted.node_mut().device_mut().mac_mut().delay_micros(10_000_000));
    assert_ok!(block_on(rebooted.step()));
    assert!(rebooted.trust_center().network_key_rotation().is_none());
    assert_eq!(rebooted.node().device().aps().nwk().nib().active_key_seq_number, sequence);
}

#[test]
fn repeated_secure_rejoin_failure_resets_and_clears_parent_state() {
    let mut child_table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(
        child_table.push(
            PersistentChild::new([0x66; 8], 0x5678)
                .with_rx_on_when_idle(false)
                .with_security_capable(true)
                .with_is_router(false)
                .with_end_device_timeout(8)
                .with_removal_pending(false)
                .with_removal_attempts(0)
                .with_reassignment_address(None)
                .with_departure_pending(false)
        )
    );
    let mut profile = profile();
    let mut device = parent_device(&profile);
    let mut security = security_store(true);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(ParentRouterApp::<_, _, _, _, _, _, _, NoObserver>::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(child_table)),
        &REJOIN_POLICY,
        parts,
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert!(!app.node().device().is_joined());
    assert!(app.node().device().secure_rejoin_pending());
    assert!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .any(|event| { matches!(event, DiagnosticEvent::SecureRejoinPending { failures: 1 }) })
    );

    for _ in 0_u32..4 {
        assert!(assert_ok!(block_on(app.step())).is_empty());
        assert_eq!(app.children().store().stores, 0, "a pending secured rejoin must retain the durable child snapshot");
        assert_eq!(assert_some!(app.children().store().table.as_ref()).len(), 1);
    }

    let events = assert_ok!(block_on(app.step()));
    assert!(matches!(events.tick, Some(StackEvent::CommissioningComplete { success: false })));
    assert!(!app.node().device().secure_rejoin_pending());
    assert_eq!(app.children().store().stores, 1, "only the reset-time clear may replace the retained snapshot");
    assert!(assert_some!(app.children().store().table.as_ref()).is_empty());
    assert!(
        app.parts()
            .diagnostics
            .events
            .iter()
            .any(|event| { matches!(event, DiagnosticEvent::SecureRejoinLimitReached { failures: 2 }) })
    );
}

#[test]
fn default_router_policy_never_self_resets() {
    assert_eq!(RouterPolicy::DEFAULT.secure_rejoin_failure_limit, 0);
    assert!(RouterPolicy::DEFAULT.is_valid());
    assert!(!RouterPolicy::DEFAULT.secure_rejoin_limit_reached(u8::MAX));
    assert!(!REJOIN_POLICY.secure_rejoin_limit_reached(1));
    assert!(REJOIN_POLICY.secure_rejoin_limit_reached(2));
}

#[test]
fn unlimited_secure_rejoin_backs_off_and_keeps_parent_state() {
    let mut child_table = PersistentChildTable::new(EXTENDED_PAN_ID);
    assert_ok!(
        child_table.push(
            PersistentChild::new([0x66; 8], 0x5678)
                .with_rx_on_when_idle(false)
                .with_security_capable(true)
                .with_is_router(false)
                .with_end_device_timeout(8)
                .with_removal_pending(false)
                .with_removal_attempts(0)
                .with_reassignment_address(None)
                .with_departure_pending(false)
        )
    );
    let mut profile = profile();
    let mut device = parent_device(&profile);
    let mut security = security_store(true);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(ParentRouterApp::<_, _, _, _, _, _, _, NoObserver>::new(
        node,
        PersistentChildren::new(CountingChildStore::with_table(child_table)),
        &NEVER_RESET_POLICY,
        parts,
    ))
    .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert!(app.node().device().secure_rejoin_pending());

    // Runtime-driven retries are released only on the router backoff:
    // 5 s, 10 s, then capped at 20 s, never at the runtime's 5 s cadence.
    let mut last_us = app.node().device().mac().monotonic_micros();
    let mut gaps_s = Vec::new();
    for _ in 0_u32..200 {
        let events = assert_ok!(block_on(app.step()));
        if matches!(events.tick, Some(StackEvent::CommissioningComplete { success: false })) {
            let now_us = app.node().device().mac().monotonic_micros();
            gaps_s.push(now_us.wrapping_sub(last_us).div_ceil(1_000_000));
            last_us = now_us;
            if gaps_s.len() == 5 {
                break;
            }
        }
        assert!(
            app.node().device().secure_rejoin_pending(),
            "a never-reset router must keep its secured rejoin pending"
        );
    }
    assert_eq!(gaps_s, [5, 10, 20, 20, 20]);
    assert!(app.node().device().secure_rejoin_pending());
    assert_eq!(app.children().store().stores, 0, "an unlimited rejoin must never clear the durable child snapshot");
    assert_eq!(assert_some!(app.children().store().table.as_ref()).len(), 1);
    assert!(!app.parts().diagnostics.events.iter().any(|event| {
        matches!(event, DiagnosticEvent::SecureRejoinLimitReached { failures: _ } | DiagnosticEvent::FactoryReset)
    }));
}

#[test]
fn leave_without_rejoin_stays_factory_new_until_commissioning_is_requested() {
    let mut profile = profile();
    let mut device = relay_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts =
        RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(RelayRouterApp::new(node, NoChildren, &FAST_RETRY_POLICY, parts)).with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert!(app.node().device().is_joined());
    assert!(!app.awaiting_commissioning_request());
    assert!(!app.request_commissioning(), "a joined router ignores a commissioning request");
    let attempts_before = commissioning_attempts(&app.parts().diagnostics.events);

    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT_ADDRESS)),
        220,
        leave_request_frame(false, 61),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
    ));
    let events = assert_ok!(block_on(app.step()));
    assert!(matches!(events.incoming, Some(StackEvent::LeaveRequested)));
    assert!(!app.node().device().is_joined());
    assert!(
        !assert_some!(assert_ok!(app.node_mut().load_security_state())).commissioned,
        "Leave without rejoin commits factory-new state"
    );
    assert!(app.awaiting_commissioning_request());
    assert!(app.parts().diagnostics.events.contains(&DiagnosticEvent::AwaitingCommissioningRequest));
    assert!(
        !app.parts()
            .diagnostics
            .events
            .iter()
            .any(|event| matches!(event, DiagnosticEvent::RetryScheduled { delay_ms: 0, attempt: _ }))
    );

    // Far beyond the 40..80 ms retry policy: no automatic network search.
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    for _ in 0_u32..50 {
        assert_ok!(block_on(app.step()));
    }
    assert_eq!(
        commissioning_attempts(&app.parts().diagnostics.events),
        attempts_before,
        "a removed router must wait for an explicit commissioning request"
    );
    assert!(!app.node().device().is_joined());
    assert!(app.awaiting_commissioning_request());

    assert!(app.request_commissioning());
    assert!(!app.awaiting_commissioning_request());
    assert_ok!(block_on(app.step()));
    assert_eq!(
        commissioning_attempts(&app.parts().diagnostics.events),
        attempts_before + 1,
        "the explicit request starts commissioning on the next step"
    );
    assert!(app.parts().diagnostics.events.contains(&DiagnosticEvent::CommissioningRequested));
}

#[test]
fn local_leave_on_an_always_on_end_device_waits_for_a_commissioning_request() {
    let mut profile = profile();
    let mut device = always_on_end_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(AlwaysOnEndDeviceApp::new(node, &FAST_RETRY_POLICY, parts));

    assert_ok!(block_on(app.initialize()));
    assert!(app.node().device().is_joined());
    let attempts_before = commissioning_attempts(&app.parts().diagnostics.events);

    app.node_mut().device_mut().user_action(UserAction::Leave);
    let events = assert_ok!(block_on(app.step()));
    assert!(matches!(events.tick, Some(StackEvent::Left)));
    assert!(app.awaiting_commissioning_request());
    for _ in 0_u32..50 {
        assert_ok!(block_on(app.step()));
    }
    assert_eq!(commissioning_attempts(&app.parts().diagnostics.events), attempts_before);

    assert!(app.request_commissioning());
    assert_ok!(block_on(app.step()));
    assert_eq!(commissioning_attempts(&app.parts().diagnostics.events), attempts_before + 1);
}

#[test]
fn product_requested_reset_still_recommissions_immediately() {
    let mut profile = profile();
    let mut device = relay_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(RelayRouterApp::new(node, NoChildren, &FAST_RETRY_POLICY, parts)).with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    assert_ok!(block_on(app.urgent_factory_reset_and_recommission()));
    assert!(!app.awaiting_commissioning_request());
    let attempts_before = commissioning_attempts(&app.parts().diagnostics.events);
    assert_ok!(block_on(app.step()));
    assert_eq!(commissioning_attempts(&app.parts().diagnostics.events), attempts_before + 1);
}

#[test]
fn exhausted_device_annce_backs_off_instead_of_resetting_in_a_tight_loop() {
    let mut profile = profile();
    let mut device = parent_device(&profile);
    script_fresh_router_join(&mut device);
    // Association and Transport Key succeed; every Device_annce transmit fails.
    device.mac_mut().set_tx_failures(u32::MAX);
    let mut security = RamSecurityStateStore::new();
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts = RouterParts::new(NoStatus, TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app =
        assert_ok!(ParentRouterApp::new(node, PersistentChildren::new(CountingChildStore::default()), &POLICY, parts))
            .with_test_gp_store();

    assert_ok!(block_on(app.initialize()));
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    assert!(
        app.node().device().steering_diagnostics().device_annce_exhausted(),
        "the scripted join must fail at Device_annce"
    );
    assert!(!app.node().device().is_joined());
    assert!(!app.factory_reset_pending());
    let events = &app.parts().diagnostics.events;
    assert_eq!(
        events.iter().filter(|event| matches!(event, DiagnosticEvent::FactoryReset)).count(),
        1,
        "the partial join is discarded exactly once"
    );
    assert!(
        events.iter().any(|event| matches!(event, DiagnosticEvent::RetryScheduled { delay_ms: 5_000, attempt: _ }))
    );
    assert!(
        !events.iter().any(|event| matches!(event, DiagnosticEvent::RetryScheduled { delay_ms: 0, attempt: _ })),
        "a repeatable announce failure must not recommission immediately"
    );
    assert_eq!(commissioning_attempts(events), 1);

    // The 5 s backoff is pending: bounded 20 ms steps do not start steering
    // again, and no further factory reset (security journal write) happens.
    for _ in 0_u32..10 {
        assert_ok!(block_on(app.step()));
    }
    let later_events = &app.parts().diagnostics.events;
    assert_eq!(commissioning_attempts(later_events), 1);
    assert_eq!(later_events.iter().filter(|event| matches!(event, DiagnosticEvent::FactoryReset)).count(), 1);
}

/// Regression: a router used to treat its join parent's Leave indication as
/// the loss of its own network, start a secured rejoin and, once that failed
/// `secure_rejoin_failure_limit` times, factory-reset. R22 §3.6.1.10.3 keeps a
/// router on the network unless that parent also removed its children.
#[test]
fn router_keeps_its_network_when_its_parent_leaves() {
    let mut profile = profile();
    let mut device = relay_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts =
        RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(RelayRouterApp::new(node, NoChildren, &RouterPolicy::DEFAULT, parts)).with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    assert!(app.node().device().is_joined());

    let parent_left = LeaveCommand::new(false, false, false);
    let events = deliver(
        &mut app,
        ShortAddress::COORDINATOR,
        leave_frame(
            ShortAddress::COORDINATOR,
            COORDINATOR_IEEE,
            ShortAddress::BROADCAST_RX_ON_WHEN_IDLE,
            parent_left,
            61,
        ),
    );
    assert!(events.incoming.is_none());
    // Well past the default policy's three 5 s rejoin retries.
    run_idle(&mut app, 3_000);

    assert!(app.node().device().is_joined());
    let state = assert_some!(assert_ok!(app.node_mut().load_security_state()));
    assert!(state.commissioned);
    assert!(!state.rejoin_pending);
    assert_eq!(state.network_key, NETWORK_KEY);
    assert_eq!(state.short_address, SHORT_ADDRESS);
    let diagnostics = &app.parts().diagnostics.events;
    assert_eq!(factory_resets(diagnostics), 0);
    assert!(!diagnostics.iter().any(|event| matches!(
        event,
        DiagnosticEvent::StackEvent(_) | DiagnosticEvent::SecureRejoinFailed { error: _, failures: _ }
    )));
}

/// R22 §3.6.1.10.4: Leave with rejoin = 1 keeps every network attribute.
/// While the rejoin keeps failing the runtime retries on its timer and the
/// stored network, key and rejoin intent stay intact; only the product's
/// explicit give-up limit may ever discard them.
#[test]
fn leave_with_rejoin_keeps_network_state_while_the_rejoin_fails() {
    let mut profile = profile();
    let mut device = relay_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts =
        RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(RelayRouterApp::new(node, NoChildren, &PATIENT_REJOIN_POLICY, parts)).with_test_gp_store();
    assert_ok!(block_on(app.initialize()));

    let events = deliver(&mut app, ShortAddress::COORDINATOR, leave_request_frame(true, 61));
    assert!(matches!(events.incoming, Some(StackEvent::RejoinRequested)));
    // About a minute of an unreachable network.
    run_idle(&mut app, 3_000);

    let state = assert_some!(assert_ok!(app.node_mut().load_security_state()));
    assert!(state.commissioned, "rejoin = 1 must not discard the network");
    assert!(state.rejoin_pending);
    assert_eq!(state.network_key, NETWORK_KEY);
    assert_eq!(state.extended_pan_id, EXTENDED_PAN_ID);
    assert!(state.tclk_present);
    let diagnostics = &app.parts().diagnostics.events;
    assert_eq!(factory_resets(diagnostics), 0);
    let retries = diagnostics
        .iter()
        .filter(|event| matches!(event, DiagnosticEvent::SecureRejoinRetryFailed { failures: _ }))
        .count();
    assert!(retries >= 2, "the rejoin is retried ({retries})");
    assert!(retries <= 13, "retries are paced by the 5 s timer, not a tight loop ({retries})");
}

/// Without a router parent in the way the coordinator, which is the Trust
/// Center, still removes a router with Leave rejoin = 0 and the router
/// commits factory-new state, as for a Leave from its parent.
#[test]
fn trust_center_leave_without_rejoin_removes_a_router_behind_another_router() {
    let mut profile = profile();
    let mut device = relay_device(&profile);
    let mut security = RamSecurityStateStore::new();
    let mut state = commissioned_router_state(false);
    state.parent_address = OTHER_ROUTER.get();
    state.depth = 2;
    assert_ok!(security.store(&state));
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts =
        RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(RelayRouterApp::new(node, NoChildren, &FAST_RETRY_POLICY, parts)).with_test_gp_store();
    assert_ok!(block_on(app.initialize()));
    assert!(app.node().device().is_joined());

    let events = deliver(&mut app, OTHER_ROUTER, leave_request_frame(false, 61));

    assert!(matches!(events.incoming, Some(StackEvent::LeaveRequested)));
    assert!(!app.node().device().is_joined());
    assert!(!assert_some!(assert_ok!(app.node_mut().load_security_state())).commissioned);
}

/// A Leave request from a router that is neither our parent nor the Trust
/// Center has no authority over this router and changes nothing.
#[test]
fn leave_request_from_an_unrelated_router_is_ignored() {
    let mut profile = profile();
    let mut device = relay_device(&profile);
    let mut security = security_store(false);
    let node = node::Node::new(&mut device, &mut security, &mut profile);
    let parts =
        RouterParts::new(RecordingStatus::default(), TestSupervisor::default(), RecordingDiagnostics::default());
    let mut app = assert_ok!(RelayRouterApp::new(node, NoChildren, &RouterPolicy::DEFAULT, parts)).with_test_gp_store();
    assert_ok!(block_on(app.initialize()));

    for rejoin in [false, true] {
        let leave = LeaveCommand::new(rejoin, false, true);
        let events = deliver(
            &mut app,
            OTHER_ROUTER,
            leave_frame(
                OTHER_ROUTER,
                OTHER_ROUTER_IEEE,
                ShortAddress::new(SHORT_ADDRESS),
                leave,
                61 + u32::from(rejoin),
            ),
        );
        assert!(events.incoming.is_none());
    }
    run_idle(&mut app, 500);

    assert!(app.node().device().is_joined());
    let state = assert_some!(assert_ok!(app.node_mut().load_security_state()));
    assert!(state.commissioned);
    assert!(!state.rejoin_pending);
    assert_eq!(factory_resets(&app.parts().diagnostics.events), 0);
}

#[test]
fn router_app_errors_describe_themselves() {
    assert_eq!(RouterAppError::NotInitialized.to_string(), "the lifecycle was not initialized yet");
    assert_eq!(
        RouterAppError::Security(security_store::Error::Full).to_string(),
        "the durable security state failed: the security store is full"
    );
    assert_eq!(
        RouterAppError::InvalidRunAgainDelay { delay_ms: 7 }.to_string(),
        "the runtime asked to run again after 7 ms, beyond the clock's range"
    );
}
