//! Power cuts at every journal commit of a network-key rotation, of an
//! initial-key completion and (`ncp-capacity`) of a departure that keeps a
//! secret key followed by the device's return.

use super::*;

/// The sleepy child of the Trust Center.
const CHILD: [u8; 8] = [0x76; 8];
/// The longest poll interval of the sleepy child.
const MAX_POLL_US: u32 = 20_000_000;
/// The short address of the sleepy child.
const SHORT: u16 = 0x4376;

/// The router child of the Trust Center that reports the departure and the
/// return of [`DEPARTED`] under its own key.
#[cfg(feature = "ncp-capacity")]
const ROUTER: [u8; 8] = [0x52; 8];
/// The link key of [`ROUTER`].
#[cfg(feature = "ncp-capacity")]
const ROUTER_KEY: [u8; 16] = [0x5B; 16];
/// The short address of [`ROUTER`].
#[cfg(feature = "ncp-capacity")]
const ROUTER_SHORT: u16 = 0x4252;
/// The device behind [`ROUTER`] that departs and returns.
#[cfg(feature = "ncp-capacity")]
const DEPARTED: [u8; 8] = [0x6E; 8];
/// The secret (provisioned) link key of [`DEPARTED`].
#[cfg(feature = "ncp-capacity")]
const DEPARTED_KEY: [u8; 16] = [0x6F; 16];
/// The short address of [`DEPARTED`] before it departs.
#[cfg(feature = "ncp-capacity")]
const DEPARTED_SHORT: u16 = 0x436E;
/// The short address of [`DEPARTED`] after its return.
#[cfg(feature = "ncp-capacity")]
const RETURNED_SHORT: u16 = 0x446E;

/// The journal commits the power cuts are placed at, in the order they
/// happen.
#[derive(Default)]
struct Cuts {
    /// Whether commits are traced (and cut).
    active:  bool,
    /// The index of the commit to fail, if any.
    fail_at: Option<usize>,
    /// Whether the cut happened.
    failed:  bool,
    /// The traced commits.
    trace:   Vec<Journal>,
}

impl Cuts {
    /// Trace from now on and fail the commit `fail_at`, if any.
    fn arm(&mut self, fail_at: Option<usize>) { *self = Self { active: true, fail_at, ..Default::default() }; }

    /// Trace a commit to `journal`; whether it fails (as every later one).
    fn before_commit(&mut self, journal: Journal) -> bool {
        if !self.active {
            return false;
        }
        let index = self.trace.len();
        self.trace.push(journal);
        if self.fail_at == Some(index) {
            self.failed = true;
            self.active = false;
        }
        self.failed
    }

    /// Stop tracing, check that the armed cut was reached and reported in
    /// `result`, and return the trace.
    fn finish(&mut self, result: Result<(), RouterAppError>) -> Vec<Journal> {
        self.active = false;
        if let Some(index) = self.fail_at {
            assert!(self.failed, "cut {index} was not reached: {:?}", self.trace);
            assert!(result.as_ref().err().is_some(), "cut {index} was swallowed: {:?}", self.trace);
        } else {
            assert_eq!(result, Ok(()), "the uncut run fails");
        }
        self.trace.clone()
    }
}

/// What a rotation cut left behind.
struct CutRotation {
    /// The security state before the rotation.
    initial:   PersistentSecurityState,
    /// The security state the cut left durable.
    persisted: PersistentSecurityState,
    /// The NWK frame counters sent before the cut.
    sent:      Vec<u32>,
    /// The journal commits up to the cut.
    trace:     Vec<Journal>,
}

/// A store whose commits are traced and cut by the shared [`Cuts`].
#[derive(Clone, Default)]
struct CutStore<S> {
    /// The shared cuts.
    cuts:  Rc<RefCell<Cuts>>,
    /// The backing store.
    inner: S,
}

impl<S> ChildTableStore for CutStore<S>
where
    S: ChildTableStore,
{
    fn load(&mut self) -> Result<Option<PersistentChildTable>, child_store::Error> { self.inner.load() }

    fn pre_erase_step(&mut self) -> Result<bool, child_store::Error> { Ok(false) }

    fn store(&mut self, table: &PersistentChildTable) -> Result<(), child_store::Error> {
        if self.cuts.borrow_mut().before_commit(Journal::Children) {
            return Err(child_store::Error::Hardware);
        }
        self.inner.store(table)
    }
}

impl<S> SecurityStateStore for CutStore<S>
where
    S: SecurityStateStore,
{
    fn commit_denied_device(&mut self, denied: DeniedDevice) -> Result<(), security_store::Error> {
        self.inner.commit_denied_device(denied)
    }

    fn commit_departed_key(&mut self, departed: DepartedKey) -> Result<(), security_store::Error> {
        if self.cuts.borrow_mut().before_commit(Journal::Departed) {
            return Err(security_store::Error::Hardware);
        }
        self.inner.commit_departed_key(departed)
    }

    fn commit_replay_counter(&mut self, replay: PersistentReplayCounter) -> Result<(), security_store::Error> {
        if self.cuts.borrow_mut().before_commit(Journal::Replay) {
            return Err(security_store::Error::Hardware);
        }
        self.inner.commit_replay_counter(replay)
    }

    fn load(&mut self) -> Result<Option<PersistentSecurityState>, security_store::Error> { self.inner.load() }

    fn retain_denied_devices(&mut self, retain: &dyn Fn(DeniedDevice) -> bool) -> Result<usize, security_store::Error> {
        self.inner.retain_denied_devices(retain)
    }

    fn retain_departed_keys(&mut self, retain: &dyn Fn(DepartedKey) -> bool) -> Result<usize, security_store::Error> {
        if self.cuts.borrow_mut().before_commit(Journal::DepartedRetirement) {
            return Err(security_store::Error::Hardware);
        }
        self.inner.retain_departed_keys(retain)
    }

    fn retain_replay_counters(
        &mut self,
        retain: &dyn Fn(PersistentReplayCounter) -> bool,
    ) -> Result<usize, security_store::Error> {
        retain_through_tombstones(self, retain)
    }

    fn store(&mut self, state: &PersistentSecurityState) -> Result<(), security_store::Error> {
        if self.cuts.borrow_mut().before_commit(Journal::Security) {
            return Err(security_store::Error::Hardware);
        }
        self.inner.store(state)
    }

    fn tombstone_replay_counters(&mut self, tombstone: ReplayCounterTombstone) -> Result<(), security_store::Error> {
        if self.cuts.borrow_mut().before_commit(Journal::Tombstone) {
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
        self.inner.visit_replay_counters(visitor)
    }
}

impl<S> TrustCenterDeviceStore for CutStore<S>
where
    S: TrustCenterDeviceStore,
{
    fn clear(&mut self) -> Result<(), trust_center_store::Error> { self.inner.clear() }

    fn compact(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
        self.store(state)
    }

    fn load(&mut self) -> Result<Option<PersistentTrustCenterState>, trust_center_store::Error> {
        let mut state = PersistentTrustCenterState::new([0; 8]);
        Ok(self.load_into(&mut state)?.then_some(state))
    }

    fn load_into(&mut self, state: &mut PersistentTrustCenterState) -> Result<bool, trust_center_store::Error> {
        self.inner.load_into(state)
    }

    fn pre_erase_step(&mut self) -> Result<bool, trust_center_store::Error> { Ok(false) }

    fn store(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
        if self.cuts.borrow_mut().before_commit(Journal::TrustCenter) {
            return Err(trust_center_store::Error::Hardware);
        }
        self.inner.store(state)
    }

    fn wants_compaction(&self) -> bool { false }
}

/// The journals a commit goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Journal {
    /// The child table.
    Children,
    /// A departure marker.
    Departed,
    /// The retirement of departure markers.
    DepartedRetirement,
    /// An incoming replay floor.
    Replay,
    /// The security snapshot.
    Security,
    /// A replay floor tombstone.
    Tombstone,
    /// The Trust Center state.
    TrustCenter,
}

/// The stores of the Trust Center, handed on from one boot to the next.
#[derive(Default)]
struct Stores {
    /// The child table.
    children: CutStore<FaultChildStore>,
    /// The cuts the stores share.
    cuts:     Rc<RefCell<Cuts>>,
    /// The security journal.
    security: CutStore<RamSecurityStateStore>,
    /// The Trust Center journal, moved into each boot's app.
    tc:       CutStore<RamTrustCenterDeviceStore>,
}

impl Stores {
    /// A commissioned coordinator with the sleepy child.
    fn new() -> Self { Self::with_child(persistent_child(CHILD, SHORT, false)) }

    /// A commissioned coordinator with the one child `child`.
    fn with_child(child: PersistentChild) -> Self {
        let cuts = Rc::new(RefCell::new(Cuts::default()));
        let mut security = RamSecurityStateStore::new();
        assert_ok!(security.store(&commissioned_coordinator_state()));
        let mut children = PersistentChildTable::new(EXTENDED_PAN_ID);
        assert_ok!(children.push(child));
        Self {
            children: CutStore { cuts: Rc::clone(&cuts), inner: FaultChildStore::with_table(children) },
            security: CutStore { cuts: Rc::clone(&cuts), inner: security },
            tc: CutStore { cuts: Rc::clone(&cuts), inner: RamTrustCenterDeviceStore::new() },
            cuts,
        }
    }
}

/// The Trust Center app over the cut stores.
type CutApp<'app> = TrustCenterCoordinatorApp<
    'app,
    mock::Mac,
    CutStore<RamSecurityStateStore>,
    TestProfile,
    CutStore<FaultChildStore>,
    CutStore<RamTrustCenterDeviceStore>,
    NoStatus,
    TestSupervisor,
    NoDiagnostics,
>;

#[cfg(feature = "ncp-capacity")]
#[test]
fn a_kept_departure_and_its_return_recover_at_every_commit() {
    let control = departure_cut(None);
    assert!(control.contains(&Journal::TrustCenter), "the departure never commits the TC journal: {control:?}");
    assert!(control.contains(&Journal::Departed), "the departure is never marked: {control:?}");
    assert!(control.contains(&Journal::DepartedRetirement), "the marker is never retired: {control:?}");
    assert!(!control.contains(&Journal::Tombstone), "a kept device is revoked: {control:?}");
    assert!(control.len() <= 32, "keep the sweep bounded: {control:?}");
    for index in 0..control.len() {
        assert_eq!(departure_cut(Some(index)), assert_some!(control.get(..=index)), "cut {index}");
    }
}

/// One boot of the Trust Center over `stores`.
fn app<'app>(
    stores: &'app mut Stores,
    device: &'app mut ZigbeeDevice<mock::Mac, Router>,
    profile: &'app mut TestProfile,
) -> Option<CutApp<'app>> {
    assert_ok!(device.set_network_key_forwarding_max_poll_interval_us(MAX_POLL_US));
    let app = assert_ok!(TrustCenterCoordinatorApp::new(
        node::Node::new(device, &mut stores.security, profile),
        PersistentChildren::new(stores.children.clone()),
        take(&mut stores.tc),
        &POLICY,
        RouterParts::new(NoStatus, TestSupervisor::default(), NoDiagnostics),
    ));
    Some(app.with_test_gp_store())
}

/// Assert that the restored coordinator kept the sleepy child.
fn assert_child_kept(app: &CutApp<'_>) {
    let children = assert_some!(app.coordinator().children().store().inner.table());
    assert!(children.child(&CHILD).is_some(), "the recovery loses the child");
}

/// Assert what the rotation cut at `fail_at` left durable, starting from
/// the security state `initial`; returns the persisted security state.
fn assert_cut_rotation_state(
    app: &mut CutApp<'_>,
    initial: &PersistentSecurityState,
) -> Option<PersistentSecurityState> {
    let persisted = assert_some!(assert_ok!(app.node_mut().load_security_state()));
    let tc_state = assert_some!(assert_ok!(app.trust_center_mut().store_mut().load()));
    if persisted.key_sequence != initial.key_sequence {
        assert!(persisted.secondary_network_key_is_previous, "the activated key loses the previous one");
        assert_eq!(persisted.staged_network_key, initial.network_key, "the previous key is not retained");
        assert!(
            tc_state.rotation().is_none_or(|rotation| rotation.phase == NetworkKeyRotationPhase::Activating),
            "the activated key is not recorded as activating"
        );
    } else if let Some(rotation) = tc_state.rotation() {
        assert!(persisted.staged_network_key_present, "the prepared rotation has no staged key");
        assert_eq!(persisted.staged_key_sequence, rotation.target_sequence, "the staged key is not the target");
    } else {
        // No rotation was prepared durably: nothing to check.
    }
    Some(persisted)
}

/// Assert that [`DEPARTED`] is kept with its key, its location forgotten,
/// and marked departed.
#[cfg(feature = "ncp-capacity")]
fn assert_departed_and_marked(app: &mut CutApp<'_>) {
    assert_eq!(
        departed_record(app),
        (DEPARTED_KEY, [0; 8], 0xFFFF),
        "the departure keeps the key and forgets the location"
    );
    assert_eq!(departure_markers(app).len(), 1, "the departure is not marked");
}

/// Assert that the network key went out to the polling child.
fn assert_key_delivered(app: &CutApp<'_>) {
    assert!(
        app.node().device().mac().tx_history().iter().any(|frame| frame.indirect),
        "the key is not delivered on the poll"
    );
}

/// Assert that the return of [`DEPARTED`] retired its marker.
#[cfg(feature = "ncp-capacity")]
fn assert_marker_retired(app: &mut CutApp<'_>) {
    assert!(departure_markers(app).is_empty(), "the return does not retire the marker");
}

/// Assert that the recovered rotation completed from `cut`.
fn assert_rotation_completed(app: &mut CutApp<'_>, cut: &CutRotation) {
    let initial = &cut.initial;
    let persisted = &cut.persisted;
    assert!(app.trust_center().network_key_rotation().is_none(), "the recovered rotation does not complete");
    let completed = assert_some!(assert_ok!(app.node_mut().load_security_state()));
    assert_eq!(completed.key_sequence, initial.key_sequence.wrapping_add(1), "the key sequence does not advance");
    assert!(completed.secondary_network_key_is_previous, "the completed rotation loses the previous key");
    assert_eq!(completed.staged_network_key, initial.network_key, "the previous key is not retained");
    assert_eq!(completed.staged_key_sequence, initial.key_sequence, "the previous key sequence is not retained");
    if persisted.staged_network_key_present && !persisted.secondary_network_key_is_previous {
        assert_eq!(completed.network_key, persisted.staged_network_key, "the recovery activates another key");
    }
    assert_eq!(completed.extended_pan_id, initial.extended_pan_id, "the rotation changes the network");
}

/// Assert that the rotation is in `phase` (`None`: complete).
fn assert_rotation_phase(app: &CutApp<'_>, phase: Option<NetworkKeyRotationPhase>) {
    assert_eq!(
        app.trust_center().network_key_rotation().map(|rotation| rotation.phase),
        phase,
        "the rotation does not wait for the sleepy child, or does not complete"
    );
}

/// Complete the initial-key intent after the reboot that followed a cut
/// at `fail_at`.
fn complete_after_reboot(app: &mut CutApp<'_>, fail_at: Option<usize>) {
    assert_eq!(pending(app), fail_at.is_some(), "neither restore nor a second MAC delivery may close the intent");
    if fail_at.is_some() {
        // The reboot forgot the RAM NWK floor, so the same announcement
        // is fresh again and completes the still-durable intent once.
        assert_ok!(receive_announce(app, 1));
        assert!(!pending(app), "the repeated announcement does not complete the intent");
        assert_ok!(receive_announce(app, 2));
    }
    assert!(!pending(app), "the intent survives its completion");
}

/// Deliver the key, then cut power at `fail_at` while the child's
/// announcement completes the intent; returns the journal trace.
fn cut_child_announcement(stores: &mut Stores, fail_at: Option<usize>) -> Vec<Journal> {
    let cuts = Rc::clone(&stores.cuts);
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let mut running = assert_some!(app(stores, &mut device, &mut test_profile));
    assert_ok!(block_on(running.initialize()));
    assert_ok!(poll_child(&mut running));
    assert!(running.node().device().mac().tx_history().iter().any(|frame| frame.indirect), "the key is not delivered");
    assert!(pending(&mut running), "MAC delivery is not authenticated completion");
    cuts.borrow_mut().arm(fail_at);
    let result = receive_announce(&mut running, 1);
    let trace = cuts.borrow_mut().finish(result);
    assert_eq!(pending(&mut running), fail_at.is_some(), "the announcement completes the intent only without a cut");
    // Incoming NWK floors are RAM-only: nothing about the announcement
    // reaches the security journal.
    assert!(
        !nwk_replay_sources(running.node_mut().device_and_security_store_mut().1).contains(&CHILD),
        "the child's NWK floor reached the security journal"
    );
    let tc = take(running.trust_center_mut().store_mut());
    drop(running);
    stores.tc = tc;
    trace
}

/// Run the departure and return with a power cut at `fail_at`; returns
/// the journal trace.
#[cfg(feature = "ncp-capacity")]
fn cut_departure_and_return(stores: &mut Stores, fail_at: Option<usize>) -> Vec<Journal> {
    let cuts = Rc::clone(&stores.cuts);
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let mut running = assert_some!(app(stores, &mut device, &mut test_profile));
    assert_ok!(block_on(running.initialize()));
    cuts.borrow_mut().arm(fail_at);
    let result = depart_and_return(&mut running);
    let trace = cuts.borrow_mut().finish(result);
    let tc = take(running.trust_center_mut().store_mut());
    drop(running);
    stores.tc = tc;
    trace
}

/// Run a sleepy network-key rotation with a power cut at `fail_at`, and
/// assert what it left durable.
fn cut_rotation(stores: &mut Stores, fail_at: Option<usize>) -> Option<CutRotation> {
    let cuts = Rc::clone(&stores.cuts);
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let mut running = assert_some!(app(stores, &mut device, &mut test_profile));
    assert_ok!(block_on(running.initialize()));
    let initial = assert_some!(assert_ok!(running.node_mut().load_security_state()));
    running.node_mut().device_mut().mac_mut().clear_tx_history();
    cuts.borrow_mut().arm(fail_at);
    let result = rotate(&mut running);
    let trace = cuts.borrow_mut().finish(result);
    let persisted = assert_some!(assert_cut_rotation_state(&mut running, &initial));
    let sent = nwk_counters(running.node().device().mac());
    let tc = take(running.trust_center_mut().store_mut());
    drop(running);
    stores.tc = tc;
    Some(CutRotation { initial, persisted, sent, trace })
}

/// [`DEPARTED`] departs (its marker committed) and returns with a secured
/// rejoin (its marker retired), checked between the steps.
#[cfg(feature = "ncp-capacity")]
fn depart_and_return(app: &mut CutApp<'_>) -> Result<(), RouterAppError> {
    router_reports(app, ApsUpdateDeviceStatus::DeviceLeft, DEPARTED_SHORT, 1)?;
    assert_departed_and_marked(app);
    router_reports(app, ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin, RETURNED_SHORT, 2)?;
    block_on(app.step())?;
    assert_marker_retired(app);
    Ok(())
}

/// The link key, parent and short address of [`DEPARTED`] in the Trust
/// Center journal of `app`.
#[cfg(feature = "ncp-capacity")]
fn departed_record(app: &mut CutApp<'_>) -> ([u8; 16], [u8; 8], u16) {
    let state = assert_some!(assert_ok!(app.trust_center_mut().store_mut().load()));
    let kept = assert_some!(state.device(&DEPARTED), "the device is not kept");
    (kept.device.link_key, kept.device.parent_address, kept.device.short_address.get())
}

/// The journal trace of a departure and return with a power cut at
/// `fail_at`, after checking the recovery.
#[cfg(feature = "ncp-capacity")]
fn departure_cut(fail_at: Option<usize>) -> Vec<Journal> {
    let mut stores = Stores::with_child(persistent_child(ROUTER, ROUTER_SHORT, true));
    provision_router_and_device(&mut stores);
    let trace = cut_departure_and_return(&mut stores, fail_at);
    recover_departure(&mut stores, fail_at);
    trace
}

/// The departure markers in the security journal of `app`.
#[cfg(feature = "ncp-capacity")]
fn departure_markers(app: &mut CutApp<'_>) -> Vec<DepartedKey> {
    let mut markers = Vec::new();
    assert_ok!(app.node_mut().device_and_security_store_mut().1.visit_departed_keys(&mut |departed| {
        markers.push(departed);
    }));
    markers
}

/// The journal trace of an initial-key completion with a power cut at
/// `fail_at`, after checking the recovery. One coordinator at a time per
/// stack frame: each phase builds its own device and app (NCP-capacity
/// tables) and hands the stores on.
fn initial_completion_cut(fail_at: Option<usize>) -> Vec<Journal> {
    let mut stores = Stores::new();
    provision_pending_child(&mut stores);
    let trace = cut_child_announcement(&mut stores, fail_at);
    recover_pending_completion(&mut stores, fail_at);
    trace
}

/// The sent NWK frame counters.
fn nwk_counters(mac: &mock::Mac) -> Vec<u32> {
    mac.tx_history()
        .iter()
        .filter_map(|record| {
            let frame = record.payload.as_slice();
            let (header, header_len) = assert_some!(NwkHeader::parse(frame));
            header.frame_control.security().then(|| {
                let (security, _) = assert_some!(NwkSecurityHeader::parse(assert_some!(frame.get(header_len..))));
                security.frame_counter
            })
        })
        .collect()
}

/// Whether the Trust Center journal still holds the child's initial-key
/// intent.
fn pending(app: &mut CutApp<'_>) -> bool {
    let state = assert_some!(assert_ok!(app.trust_center_mut().store_mut().load()));
    assert_some!(state.device(&CHILD)).network_key_pending
}

/// A poll of the sleepy child, and one step.
fn poll_child(app: &mut CutApp<'_>) -> Result<(), RouterAppError> {
    app.node_mut().device_mut().mac_mut().enqueue_command_event(MacCommandEvent::DataRequest(
        MlmeDataRequestIndication::new(
            None,
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
            180,
            false,
            MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT)),
        ),
    ));
    block_on(app.step()).map(|_| ())
}

/// A child provisioned with a unique link key whose network key delivery
/// is still pending, as the Trust Center journal holds it.
fn provision_pending_child(stores: &mut Stores) {
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let mut running = assert_some!(app(stores, &mut device, &mut test_profile));
    assert_ok!(block_on(running.initialize()));
    assert_ok!(running.provision_trust_center_link_key(CHILD, [0x64; 16]));
    let store = running.trust_center_mut().store_mut();
    let mut snapshot = assert_some!(assert_ok!(store.load()));
    let child = assert_some!(snapshot.device_mut(&CHILD));
    child.device.parent_address = LOCAL_IEEE;
    child.device.short_address = ShortAddress::new(SHORT);
    child.network_key_pending = true;
    assert_ok!(store.store(&snapshot));
    let tc = take(store);
    drop(running);
    stores.tc = tc;
}

/// The router child and the device behind it, both with secret keys, as
/// the Trust Center journal holds them.
#[cfg(feature = "ncp-capacity")]
fn provision_router_and_device(stores: &mut Stores) {
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let mut running = assert_some!(app(stores, &mut device, &mut test_profile));
    assert_ok!(block_on(running.initialize()));
    assert_ok!(running.provision_trust_center_link_key(ROUTER, ROUTER_KEY));
    assert_ok!(running.provision_trust_center_link_key(DEPARTED, DEPARTED_KEY));
    let store = running.trust_center_mut().store_mut();
    let mut snapshot = assert_some!(assert_ok!(store.load()));
    let router = &mut assert_some!(snapshot.device_mut(&ROUTER)).device;
    router.parent_address = LOCAL_IEEE;
    router.short_address = ShortAddress::new(ROUTER_SHORT);
    let departing = &mut assert_some!(snapshot.device_mut(&DEPARTED)).device;
    departing.parent_address = ROUTER;
    departing.short_address = ShortAddress::new(DEPARTED_SHORT);
    assert_ok!(store.store(&snapshot));
    let tc = take(store);
    drop(running);
    stores.tc = tc;
}

/// The child's `Device_annce` with the NWK frame counter `counter`, and one
/// step.
fn receive_announce(app: &mut CutApp<'_>, counter: u32) -> Result<(), RouterAppError> {
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        200,
        device_announce_frame(ShortAddress::new(SHORT), CHILD, SHORT, CHILD, counter),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(SHORT)),
    ));
    let result = block_on(app.step()).map(|_| ());
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    result
}

/// Restart after the cut at `fail_at`: the device is still kept with its
/// key, at most one marker is left and none that names a device the Trust
/// Center does not keep as departed (a stale one is dropped at start); the
/// device's return then puts it back at its new location under its key and
/// retires every marker.
#[cfg(feature = "ncp-capacity")]
fn recover_departure(stores: &mut Stores, fail_at: Option<usize>) {
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let mut recovered = assert_some!(app(stores, &mut device, &mut test_profile));
    assert_ok!(block_on(recovered.initialize()));
    let (key, parent, _) = departed_record(&mut recovered);
    assert_eq!(key, DEPARTED_KEY, "cut {fail_at:?} loses the device's key");
    let markers = departure_markers(&mut recovered);
    assert!(markers.len() <= 1, "cut {fail_at:?} leaves {markers:?}");
    for marker in &markers {
        assert_eq!(marker.address, DEPARTED, "cut {fail_at:?}: a marker of another device");
        assert_eq!(parent, [0; 8], "cut {fail_at:?}: a stale marker survives the start");
        assert!(recovered.trust_center().keeps_departed_key(*marker), "cut {fail_at:?}: the marker is not restored");
    }
    assert_ok!(router_reports(&mut recovered, ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin, RETURNED_SHORT, 3));
    assert_ok!(block_on(recovered.step()));
    assert_eq!(
        departed_record(&mut recovered),
        (DEPARTED_KEY, ROUTER, RETURNED_SHORT),
        "cut {fail_at:?}: the device is not back under its key"
    );
    assert!(departure_markers(&mut recovered).is_empty(), "cut {fail_at:?}: a marker outlives the return");
    assert_eq!(
        assert_some!(recovered.node().device().aps().security().find_key(&DEPARTED, ApsKeyType::TrustCenterLinkKey))
            .key,
        DEPARTED_KEY,
        "cut {fail_at:?}: the APS key is not the kept key"
    );
}

/// Restart after the cut: the intent survives exactly when the cut came
/// before its durable completion.
fn recover_pending_completion(stores: &mut Stores, fail_at: Option<usize>) {
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let mut recovered = assert_some!(app(stores, &mut device, &mut test_profile));
    assert_ok!(block_on(recovered.initialize()));
    assert_ok!(poll_child(&mut recovered));
    complete_after_reboot(&mut recovered, fail_at);
    let state = assert_some!(assert_ok!(recovered.trust_center_mut().store_mut().load()));
    assert_eq!(assert_some!(state.device(&CHILD)).is_router, Some(false), "the announcement records an End Device");
    assert_child_kept(&recovered);
}

/// Restart after the rotation `cut` at `fail_at` and complete the
/// rotation.
fn recover_rotation(stores: &mut Stores, cut: &CutRotation, fail_at: Option<usize>) {
    let mut test_profile = profile();
    let mut device = coordinator_device(&test_profile);
    let mut recovered = assert_some!(app(stores, &mut device, &mut test_profile));
    assert_ok!(block_on(recovered.initialize()));
    assert!(
        recovered.node().device().aps().nwk().nib().outgoing_frame_counter >= cut.persisted.global_counter_limit,
        "the reboot does not skip the reserved NWK frame counters"
    );
    resume_rotation(&mut recovered, cut);
    assert_rotation_completed(&mut recovered, cut);
    let sent = nwk_counters(recovered.node().device().mac());
    if let (Some(last_before), Some(first_after)) = (cut.sent.iter().max(), sent.iter().min()) {
        assert!(first_after > last_before, "reboot reused a transmitted counter at cut {fail_at:?}");
    }
    assert_child_kept(&recovered);
}

/// Resume (or, if none was prepared durably, restart) the rotation `cut`
/// and run it to completion.
fn resume_rotation(app: &mut CutApp<'_>, cut: &CutRotation) {
    if !cut.persisted.staged_network_key_present {
        // The first preparation never committed, so no transaction existed
        // on disk. A fresh request is required, not invented by restore.
        assert!(app.trust_center().network_key_rotation().is_none(), "restore invents a rotation");
        assert_ok!(block_on(app.request_network_key_rotation()));
    }
    assert_ok!(block_on(app.step()));
    assert_ok!(poll_child(app));
    if let Some(rotation) = app.trust_center().network_key_rotation() {
        assert_eq!(rotation.phase, NetworkKeyRotationPhase::WaitingForPropagation, "the rotation does not wait");
        assert_eq!(
            app.node().device().aps().nwk().nib().active_key_seq_number,
            cut.initial.key_sequence,
            "the key is activated before it propagated"
        );
        block_on(app.node_mut().device_mut().mac_mut().delay_micros(MAX_POLL_US.strict_mul(2)));
        assert_ok!(block_on(app.step()));
    }
}

/// A sleepy network-key rotation from request to completion, checked
/// between its steps.
fn rotate(app: &mut CutApp<'_>) -> Result<(), RouterAppError> {
    block_on(app.request_network_key_rotation())?;
    block_on(app.step())?;
    assert_rotation_phase(app, Some(NetworkKeyRotationPhase::WaitingForPropagation));
    poll_child(app)?;
    assert_key_delivered(app);
    block_on(app.node_mut().device_mut().mac_mut().delay_micros(MAX_POLL_US.strict_mul(2)));
    block_on(app.step())?;
    assert_rotation_phase(app, None);
    Ok(())
}

/// The journal trace of a sleepy network-key rotation with a power cut at
/// `fail_at`, after checking the recovery.
fn rotation_cut(fail_at: Option<usize>) -> Vec<Journal> {
    let mut stores = Stores::new();
    let cut = assert_some!(cut_rotation(&mut stores, fail_at));
    recover_rotation(&mut stores, &cut, fail_at);
    cut.trace
}

/// An Update-Device of `status` about [`DEPARTED`] at `short` from
/// [`ROUTER`] under its key with the APS counter `counter`, and one step.
#[cfg(feature = "ncp-capacity")]
fn router_reports(
    app: &mut CutApp<'_>,
    status: ApsUpdateDeviceStatus,
    short: u16,
    counter: u32,
) -> Result<(), RouterAppError> {
    let mac = app.node_mut().device_mut().mac_mut();
    mac.set_rx_delay_us(0);
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::COORDINATOR),
        210,
        update_device_frame(
            ShortAddress::new(ROUTER_SHORT),
            ROUTER,
            ROUTER_KEY,
            DEPARTED,
            ShortAddress::new(short),
            counter,
            status,
        ),
        false,
        MacAddress::Short(PanId::new(PAN_ID), ShortAddress::new(ROUTER_SHORT)),
    ));
    let result = block_on(app.step()).map(|_| ());
    app.node_mut().device_mut().mac_mut().set_rx_delay_us(u32::MAX);
    result
}

#[test]
fn sleepy_initial_completion_recovers_at_every_tc_commit() {
    let control = initial_completion_cut(None);
    assert!(!control.contains(&Journal::Replay), "incoming NWK floors are RAM-only: {control:?}");
    assert!(control.contains(&Journal::TrustCenter), "the completion never commits the TC journal: {control:?}");
    assert!(control.len() <= 16, "keep the sweep bounded: {control:?}");
    for index in 0..control.len() {
        assert_eq!(initial_completion_cut(Some(index)), assert_some!(control.get(..=index)), "cut {index}");
    }
}

#[test]
fn sleepy_rotation_recovers_at_every_security_and_tc_commit() {
    let control = rotation_cut(None);
    assert!(control.contains(&Journal::Security), "the rotation never commits security: {control:?}");
    assert!(control.contains(&Journal::TrustCenter), "the rotation never commits the TC journal: {control:?}");
    assert!(control.len() <= 32, "keep the sweep bounded: {control:?}");
    for index in 0..control.len() {
        assert_eq!(rotation_cut(Some(index)), assert_some!(control.get(..=index)), "cut {index}");
    }
}
