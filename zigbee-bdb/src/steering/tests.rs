//! Tests of off-network steering and the event-driven unique-TCLK exchange.

use super::*;
use crate::{
    CounterReservation,
    SecurityPersistenceError,
    attributes::{BdbCommissioningStatus, NodeJoinLinkKeyType, TcLinkKeyExchangeMethod},
    tclk_exchange::{
        TCLK_EXCHANGE_DEADLINE_US,
        TCLK_EXCHANGE_START_DELAY_US,
        TCLK_MESSAGE_ATTEMPTS,
        TCLK_NODE_DESC_TIMEOUT_US,
        TCLK_REQUEST_KEY_TIMEOUT_US,
        TCLK_RETRY_BACKOFF_US,
        TCLK_VERIFY_KEY_TIMEOUT_US,
    },
};
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use zigbee_aps::{
    ApsLayer,
    apsde::{ApsFrameBuffer, IncomingNwkSecurity},
    frames::{ApsCommandId, ApsDeliveryMode, ApsFrameControl, ApsFrameType, ApsHeader},
    security::{ApsSecurity, ApsSecurityHeader, DEFAULT_TC_LINK_KEY, KEY_ID_DATA_KEY, SEC_LEVEL_ENC_MIC_32},
};
use zigbee_mac::{
    PlatformServices as _,
    mock::MockMac,
    pib::{PibAttribute, PibValue},
    primitives::{
        AssociationStatus,
        MacFrame,
        McpsDataIndication,
        MlmeAssociateConfirm,
        PanDescriptor,
        SuperframeSpec,
        ZigbeeBeaconPayload,
    },
};
use zigbee_nwk::{
    DeviceType,
    NwkLayer,
    frames::{NwkFrameControl, NwkFrameType, NwkHeader},
};
use zigbee_types::{IeeeAddress, MacAddress, PanId};
use zigbee_zdo::ZdoLayer;

/// 18-byte install code (16 data bytes + CRC-16/X-25) and its key.
#[cfg(feature = "install-code")]
const INSTALL_CODE: [u8; 18] =
    [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xD4, 0x90];
/// The link key derived from [`INSTALL_CODE`].
const INSTALL_CODE_KEY: [u8; 16] =
    [0xFA, 0x80, 0x81, 0xCA, 0xAA, 0x41, 0xD5, 0xAD, 0xE9, 0xB5, 0x65, 0x87, 0x99, 0x26, 0x8B, 0x88];
/// The 50 ms runtime tick that drives the exchange in these tests.
const TICK_US: u32 = 50_000;
/// The channel the test coordinator's beacon is heard on.
const TEST_CHANNEL: u8 = FIRST_SCAN_CHANNEL;
/// The network key the Trust Center transports.
const TEST_NETWORK_KEY: [u8; 16] = [0x5A; 16];
/// The PAN identifier of the test network.
const TEST_PAN_ID: u16 = 0x1234;
/// The short address the coordinator assigns to the joiner.
const TEST_SHORT_ADDR: u16 = 0x1A2B;
/// The Trust Center's IEEE address.
const TEST_TC_IEEE: IeeeAddress = [0xAA; 8];
/// A unique Trust Center link key \u{2014} deliberately different from the
/// global `ZigBeeAlliance09` default so `has_replacement_tc_link_key`
/// recognises it.
const TEST_UNIQUE_TCLK: [u8; 16] = [0x5C; 16];

/// State observed by the injected transmitter at one announce attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AnnounceObservation {
    /// The NWK address carried in the announcement.
    announced_address:      u16,
    /// The IEEE address carried in the announcement.
    announced_ieee:         IeeeAddress,
    /// The mock clock at the attempt.
    monotonic_micros:       u32,
    /// Whether the transported network key was still installed.
    network_key_installed:  bool,
    /// The NWK outgoing frame counter after the attempt.
    outgoing_frame_counter: u32,
    /// The node's own NWK address at the attempt.
    short_address:          u16,
}

/// Deterministic `Device_annce` transmitter used to inject TX failures.
struct ScriptedAnnce {
    /// Announce attempts made so far.
    attempts:     u8,
    /// How many of the first attempts fail.
    failures:     u8,
    /// What each attempt observed.
    observations: heapless::Vec<AnnounceObservation, 8>,
}

impl ScriptedAnnce {
    const fn always_failing() -> Self { Self::failing(u8::MAX) }

    const fn failing(failures: u8) -> Self { Self { attempts: 0, failures, observations: heapless::Vec::new() } }
}

impl DeviceAnnceTransmitter<MockMac> for ScriptedAnnce {
    async fn transmit(
        &mut self,
        zdo: &mut ZdoLayer<MockMac>,
        nwk_addr: ShortAddress,
        ieee: IeeeAddress,
    ) -> Result<(), ZdpStatus> {
        // Exercise the real secured ZDO/NWK/MAC send path so each injected
        // failure consumes, but never reuses, its outgoing frame counter.
        let transmit_result = zdo.device_annce(nwk_addr, ieee).await;
        self.attempts = self.attempts.saturating_add(1);
        let observation = AnnounceObservation {
            announced_address:      nwk_addr.get(),
            announced_ieee:         ieee,
            monotonic_micros:       zdo.nwk().mac().monotonic_micros(),
            network_key_installed:  zdo.nwk().security().active_key().is_some(),
            outgoing_frame_counter: zdo.nwk().nib().outgoing_frame_counter,
            short_address:          zdo.nwk().nib().network_address.get(),
        };
        assert!(self.observations.push(observation).is_ok(), "the observation log must hold every announce attempt");
        transmit_result?;
        if self.attempts <= self.failures { Err(ZdpStatus::NotActive) } else { Ok(()) }
    }
}

/// In-memory security persistence that records what steering stored.
#[derive(Default)]
struct TestPersistence {
    /// The committed Trust Center link-key state.
    committed:             Option<TrustCenterLinkKeyState>,
    /// Whether a distributed network was committed.
    distributed_committed: bool,
    /// The reserved network security state.
    network_reserved:      Option<NetworkSecurityState>,
    /// The reserved Trust Center link-key state.
    reserved:              Option<TrustCenterLinkKeyState>,
}

impl SecurityPersistence for TestPersistence {
    fn commit_distributed_network(&mut self) -> Result<(), SecurityPersistenceError> {
        self.distributed_committed = true;
        Ok(())
    }

    fn commit_network(
        &mut self,
        trust_center_link_key: &TrustCenterLinkKeyState,
    ) -> Result<(), SecurityPersistenceError> {
        self.committed = Some(*trust_center_link_key);
        Ok(())
    }

    fn reserve_network_security(
        &mut self,
        state: &NetworkSecurityState,
    ) -> Result<CounterReservation, SecurityPersistenceError> {
        self.network_reserved = Some(*state);
        Ok(CounterReservation { current: 0x100, limit: 0x200 })
    }

    fn reserve_trust_center_link_key(
        &mut self,
        state: &TrustCenterLinkKeyState,
    ) -> Result<CounterReservation, SecurityPersistenceError> {
        self.reserved = Some(*state);
        Ok(CounterReservation { current: 0x400, limit: 0x800 })
    }
}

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
    }
}

fn test_bdb() -> BdbLayer<MockMac> {
    let mac = MockMac::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    let nwk = NwkLayer::new(mac, DeviceType::EndDevice);
    let aps = ApsLayer::new(nwk);
    let zdo = ZdoLayer::new(aps);
    BdbLayer::new(zdo)
}

fn advance_time(bdb: &mut BdbLayer<MockMac>, micros: u32) {
    block_on(bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().delay_micros(micros));
}

#[test]
fn receiver_on_transport_key_wait_listens_between_polls_for_the_whole_window() {
    // Parent answers every poll with Frame Pending clear and nothing is
    // heard: the joiner must keep listening for a directly delivered key
    // for the full window, not burn its round budget on back-to-back polls.
    let mut bdb = test_bdb();
    let mac = bdb.zdo_mut().aps_mut().nwk_mut().mac_mut();
    mac.set_rx_delay_us(u32::MAX);
    let started = mac.monotonic_micros();

    assert!(!block_on(bdb.wait_for_transport_key()));

    let polled = bdb.zdo().nwk().mac();
    assert!(polled.monotonic_micros().wrapping_sub(started) >= TRANSPORT_KEY_WAIT_US);
    assert_eq!(polled.poll_count(), 50);
}

#[test]
fn receiver_on_transport_key_wait_reads_a_frame_heard_after_an_empty_poll() {
    let mut bdb = test_bdb();
    bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().enqueue_rx(McpsDataIndication {
        src_address:  MacAddress::Short(PanId::new(0x1A62), ShortAddress::new(0x1C2D)),
        dst_address:  MacAddress::Short(PanId::new(0x1A62), ShortAddress::new(0x6A30)),
        lqi:          200,
        payload:      assert_some!(MacFrame::from_slice(&[0x08, 0x00])),
        security_use: false,
    });

    assert!(!block_on(bdb.wait_for_transport_key()));
    assert_eq!(bdb.steering_diagnostics.passive_rx_frames, 1);
    assert_eq!(bdb.steering_diagnostics.last_frame_len, 2);
}

#[test]
fn sleepy_transport_key_wait_only_polls() {
    let mut bdb = test_bdb();
    bdb.zdo_mut().aps_mut().nwk_mut().set_rx_on_when_idle(false);
    bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().enqueue_rx(McpsDataIndication {
        src_address:  MacAddress::Short(PanId::new(0x1A62), ShortAddress::new(0x1C2D)),
        dst_address:  MacAddress::Short(PanId::new(0x1A62), ShortAddress::BROADCAST),
        lqi:          200,
        payload:      assert_some!(MacFrame::from_slice(&[0x08, 0x00])),
        security_use: false,
    });

    assert!(!block_on(bdb.wait_for_transport_key()));
    assert_eq!(bdb.steering_diagnostics.passive_rx_frames, 0);
    assert_eq!(bdb.zdo().nwk().mac().poll_count(), 128);
}

#[test]
fn tclk_exchange_fails_and_resets_after_attempt_budget() {
    let tc_ieee = [0xAA; 8];
    let mut bdb = test_bdb();
    bdb.arm_tclk_exchange_for_test(ShortAddress::COORDINATOR, tc_ieee);
    assert!(bdb.tclk_exchange_active());
    assert!(bdb.is_on_network());

    // No Node_Desc_rsp is ever injected, so each attempt must time out.
    // Advancing mock time between bounded steps drives the machine to its
    // terminal failure without monopolising a single long future.
    let mut result = None;
    for _ in 0_u32..512 {
        match block_on(bdb.advance_tclk_exchange(None)) {
            TclkProgress::InProgress => advance_time(&mut bdb, 2_000_000),
            terminal @ (TclkProgress::Complete | TclkProgress::Failed(_)) => {
                result = Some(terminal);
                break;
            },
        }
    }

    assert_eq!(
        result,
        Some(TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure)),
        "exhausting the attempt budget must fail the exchange"
    );
    assert!(!bdb.tclk_exchange_active(), "a terminal exchange must be cleared");
    assert!(!bdb.is_on_network(), "failure must reset the on-network flag consistently");
    assert!(bdb.steering_diagnostics().node_desc_requests >= 1);
}

fn step(bdb: &mut BdbLayer<MockMac>) -> TclkProgress { block_on(bdb.advance_tclk_exchange(None)) }

/// The exchange's `Node_Desc`, Request-Key and Verify-Key budgets.
fn budgets(bdb: &BdbLayer<MockMac>) -> Option<(u8, u8, u8)> {
    bdb.tclk_exchange
        .as_ref()
        .map(|exchange| (exchange.node_desc_budget, exchange.request_key_budget, exchange.verify_key_budget))
}

/// The transmissions made so far in `send_stage`; `None` for a stage that
/// sends nothing.
fn attempts(bdb: &BdbLayer<MockMac>, send_stage: TclkStage) -> Option<u16> {
    let diagnostics = bdb.steering_diagnostics();
    match send_stage {
        TclkStage::SendNodeDesc => Some(diagnostics.node_desc_requests),
        TclkStage::SendRequestKey => Some(diagnostics.request_key_attempts),
        TclkStage::SendVerifyKey => Some(diagnostics.verify_key_attempts),
        TclkStage::AwaitConfirmKey
        | TclkStage::AwaitNodeDesc
        | TclkStage::AwaitTclk
        | TclkStage::Complete
        | TclkStage::Failed
        | TclkStage::RetryNodeDesc
        | TclkStage::RetryRequestKey
        | TclkStage::RetryVerifyKey
        | TclkStage::StartDelay => None,
    }
}

fn set_stage(bdb: &mut BdbLayer<MockMac>, next: TclkStage) {
    let now = bdb.zdo().aps().nwk().mac().monotonic_micros();
    assert_some!(bdb.tclk_exchange.as_mut(), "exchange must be armed").enter(next, now);
}

fn install_unique_tclk(bdb: &mut BdbLayer<MockMac>) {
    let installed = bdb
        .zdo_mut()
        .aps_mut()
        .security_mut()
        .add_key(ApsLinkKeyEntry {
            partner_address: TEST_TC_IEEE,
            key: TEST_UNIQUE_TCLK,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x100,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        })
        .is_ok();
    assert!(installed, "the test key store must accept the unique TCLK");
}

fn unique_tclk_installed(bdb: &BdbLayer<MockMac>) -> bool {
    bdb.zdo().aps().security().find_key(&TEST_TC_IEEE, ApsKeyType::TrustCenterLinkKey).map(|entry| entry.key)
        == Some(TEST_UNIQUE_TCLK)
}

/// An unacknowledged unicast APS command header.
fn command_header(security: bool, aps_counter: u8) -> ApsHeader {
    ApsHeader {
        frame_control: ApsFrameControl {
            frame_type: ApsFrameType::Command.into(),
            delivery_mode: ApsDeliveryMode::Unicast.into(),
            ack_format: false,
            security,
            ack_request: false,
            extended_header: false,
        },
        dst_endpoint: None,
        group_address: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter,
        extended_header: None,
    }
}

/// The Confirm-Key command for the Trust Center link key of `ieee`.
fn confirm_key_command(status: u8, ieee: IeeeAddress) -> [u8; 11] {
    let [ieee0, ieee1, ieee2, ieee3, ieee4, ieee5, ieee6, ieee7] = ieee;
    // 0x04: the Trust Center link-key type.
    [ApsCommandId::ConfirmKey.into(), status, 0x04, ieee0, ieee1, ieee2, ieee3, ieee4, ieee5, ieee6, ieee7]
}

/// The wire bytes of `header`.
fn serialized_header(header: &ApsHeader) -> Option<heapless::Vec<u8, 32>> {
    let mut buf = [0_u8; 32];
    let len = header.serialize(&mut buf);
    heapless::Vec::from_slice(buf.get(..len)?).ok()
}

/// Feed the APS layer a Confirm-Key that authenticates as coming from the
/// Trust Center under the negotiated unique link key.
///
/// Only such a frame may reach the exchange's success/rejection counters.
/// `frame_counter` must increase across calls because the APS replay check
/// commits it per key entry.
fn inject_authenticated_confirm_key(bdb: &mut BdbLayer<MockMac>, status: u8, frame_counter: u32) {
    let command = confirm_key_command(status, bdb.zdo().aps().nwk().nib().ieee_address);
    let header = assert_some!(serialized_header(&command_header(true, 0x51)));

    // The Trust Center carries its IEEE address in the extended nonce so
    // the receiver can build the CCM* nonce before authentication.
    let wire_security = ApsSecurityHeader {
        security_control: (KEY_ID_DATA_KEY << 3) | (1 << 5),
        frame_counter,
        source_address: Some(TEST_TC_IEEE),
        key_seq_number: None,
    };
    let mut aux = [0_u8; 16];
    let aux_len = wire_security.serialize(&mut aux);
    let mut frame: heapless::Vec<u8, 64> = heapless::Vec::new();
    assert_ok!(frame.extend_from_slice(&header));
    assert_ok!(frame.extend_from_slice(assert_some!(aux.get(..aux_len))));
    // Zigbee transmits security level 0 but authenticates level 5.
    let mut authenticated = frame.clone();
    *assert_some!(authenticated.get_mut(header.len()), "the auxiliary header follows the APS header") |=
        SEC_LEVEL_ENC_MIC_32;
    let encrypted = assert_some!(
        ApsSecurity::new().encrypt(&authenticated, &command, &TEST_UNIQUE_TCLK, &wire_security),
        "CCM* over the Confirm-Key payload"
    );
    assert_ok!(frame.extend_from_slice(&encrypted));

    let before = bdb.zdo().aps().security_handshake_stats();
    let mut decrypted = ApsFrameBuffer::new();
    assert!(
        bdb.zdo_mut()
            .aps_mut()
            .process_incoming_aps_frame(
                &frame,
                ShortAddress::COORDINATOR,
                ShortAddress::new(TEST_SHORT_ADDR),
                200,
                IncomingNwkSecurity::new(true, Some(TEST_TC_IEEE)),
                &mut decrypted,
            )
            .is_none()
    );
    let after = bdb.zdo().aps().security_handshake_stats();
    if status == 0 {
        assert_eq!(
            Some(after.confirm_key_successes),
            before.confirm_key_successes.checked_add(1),
            "the focused fixture must reach the real Confirm-Key success path"
        );
    } else {
        assert_eq!(
            Some(after.confirm_key_rejections),
            before.confirm_key_rejections.checked_add(1),
            "the focused fixture must reach the real Confirm-Key rejection path"
        );
    }
}

fn inject_rejected_confirm_key(bdb: &mut BdbLayer<MockMac>, frame_counter: u32) {
    inject_authenticated_confirm_key(bdb, 0x01, frame_counter);
}

fn inject_successful_confirm_key(bdb: &mut BdbLayer<MockMac>, frame_counter: u32) {
    inject_authenticated_confirm_key(bdb, 0x00, frame_counter);
}

/// A joined sleepy end device with the post-network exchange armed, i.e.
/// exactly the state GSDK reaches at `EMBER_NETWORK_UP` + `Device_annce`.
fn steered_bdb() -> Option<BdbLayer<MockMac>> {
    let mut bdb = steerable_bdb()?;
    let mut announce = ScriptedAnnce::failing(0);
    let mut persistence = TestPersistence::default();
    assert_eq!(block_on(bdb.network_steering_with_announce_for_test(&mut persistence, &mut announce)), Ok(()));
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::StartDelay));
    bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();
    Some(bdb)
}

fn joined_router_bdb() -> BdbLayer<MockMac> {
    let ieee = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
    let mac = MockMac::new(ieee);
    let mut nwk = NwkLayer::new(mac, DeviceType::Router);
    nwk.set_joined(true);
    nwk.security_mut().set_network_key(TEST_NETWORK_KEY, 0);
    {
        let nib = nwk.nib_mut();
        nib.network_address = ShortAddress::new(0x3344);
        nib.pan_id = PanId::new(TEST_PAN_ID);
        nib.extended_pan_id = [0xBB; 8];
        nib.logical_channel = TEST_CHANNEL;
        nib.security_enabled = true;
        nib.outgoing_frame_counter_limit = 0x400;
    };
    let aps = ApsLayer::new(nwk);
    let mut zdo = ZdoLayer::new(aps);
    zdo.set_local_nwk_addr(ShortAddress::new(0x3344));
    zdo.set_local_ieee_addr(ieee);
    let mut bdb = BdbLayer::new(zdo);
    bdb.attributes_mut().node_is_on_a_network = true;
    bdb
}

fn transmitted_nwk_destination(bdb: &BdbLayer<MockMac>, index: usize) -> Option<ShortAddress> {
    let frame = bdb.zdo().nwk().mac().tx_history().get(index)?;
    NwkHeader::parse(frame.payload.as_slice()).map(|(header, _)| header.dst_addr)
}

#[test]
fn on_network_end_device_broadcasts_permit_joining_to_all_routers() {
    let mut bdb = assert_some!(steered_bdb());
    bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();

    assert_eq!(block_on(bdb.steer_on_network()), Ok(()));
    assert_eq!(bdb.zdo().nwk().mac().tx_history().len(), 1);
    assert_eq!(transmitted_nwk_destination(&bdb, 0), Some(ShortAddress::BROADCAST_ROUTERS_AND_COORDINATOR),);
    assert!(
        !bdb.zdo().nwk().nib().permit_joining,
        "an end device broadcasts the request but cannot admit children locally"
    );
    assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::Success,);
}

#[test]
fn on_network_router_broadcasts_before_opening_local_permit_joining() {
    let mut bdb = joined_router_bdb();

    assert_eq!(block_on(bdb.steer_on_network()), Ok(()));
    assert_eq!(bdb.zdo().nwk().mac().tx_history().len(), 1);
    assert_eq!(transmitted_nwk_destination(&bdb, 0), Some(ShortAddress::BROADCAST_ROUTERS_AND_COORDINATOR),);
    assert!(bdb.zdo().nwk().nib().permit_joining);
    assert_eq!(
        Some(bdb.zdo().nwk().nib().permit_joining_duration),
        u8::try_from(BDB_MIN_COMMISSIONING_TIME.min(254)).ok()
    );
}

/// Walk the start delay and land on the first `Node_Desc` transmission.
fn arrive_at_send_node_desc(bdb: &mut BdbLayer<MockMac>) {
    advance_time(bdb, TCLK_EXCHANGE_START_DELAY_US);
    assert_eq!(step(bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::SendNodeDesc));
}

/// The budgets left once `spent` transmissions of `send_stage` were made;
/// `None` for a stage that sends nothing.
fn expected_budgets_after(send_stage: TclkStage, spent: u8) -> Option<(u8, u8, u8)> {
    let remaining = TCLK_MESSAGE_ATTEMPTS.checked_sub(spent)?;
    match send_stage {
        TclkStage::SendNodeDesc => Some((remaining, TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS)),
        TclkStage::SendRequestKey => Some((TCLK_MESSAGE_ATTEMPTS, remaining, TCLK_MESSAGE_ATTEMPTS)),
        TclkStage::SendVerifyKey => Some((TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS, remaining)),
        TclkStage::AwaitConfirmKey
        | TclkStage::AwaitNodeDesc
        | TclkStage::AwaitTclk
        | TclkStage::Complete
        | TclkStage::Failed
        | TclkStage::RetryNodeDesc
        | TclkStage::RetryRequestKey
        | TclkStage::RetryVerifyKey
        | TclkStage::StartDelay => None,
    }
}

/// Step once after `elapsed_us` and check that the exchange stays in
/// `stage` with `sent` transmissions of `send_stage` made.
fn assert_paced_step(bdb: &mut BdbLayer<MockMac>, elapsed_us: u32, send_stage: TclkStage, stage: TclkStage, sent: u8) {
    advance_time(bdb, elapsed_us);
    assert_eq!(step(bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(stage));
    assert_eq!(attempts(bdb, send_stage), Some(u16::from(sent)));
    assert_eq!(budgets(bdb), expected_budgets_after(send_stage, sent));
    assert!(bdb.tclk_exchange_active());
    assert!(bdb.is_on_network());
}

fn assert_transient_send_errors_are_paced(send_stage: TclkStage, retry_stage: TclkStage, await_stage: TclkStage) {
    let mut bdb = assert_some!(steered_bdb());
    if send_stage == TclkStage::SendVerifyKey {
        install_unique_tclk(&mut bdb);
    }
    assert!(expected_budgets_after(send_stage, 1).is_some(), "the stage under test must send");
    set_stage(&mut bdb, send_stage);
    bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().set_tx_failures(2);

    let started = bdb.zdo().aps().nwk().mac().monotonic_micros();
    assert_paced_step(&mut bdb, 0, send_stage, retry_stage, 1);

    // Four consecutive 50 ms runtime ticks must not spend another
    // transmission budget or decommission the joined device.
    for _ in 0_u32..4 {
        assert_paced_step(&mut bdb, TICK_US, send_stage, retry_stage, 1);
    }
    assert_eq!(bdb.zdo().aps().nwk().mac().monotonic_micros().wrapping_sub(started), 200_000);

    // The retry is enabled only after the explicit 250 ms backoff. The
    // backoff transition is itself bounded; the following 50 ms runtime
    // tick performs the second transmission, which is also fault-injected.
    assert_paced_step(&mut bdb, TICK_US, send_stage, send_stage, 1);
    assert_paced_step(&mut bdb, TICK_US, send_stage, retry_stage, 2);

    // A third attempt after one more backoff and runtime tick succeeds and
    // opens only this message type's response window; the other budgets
    // remain untouched.
    assert_paced_step(&mut bdb, TCLK_RETRY_BACKOFF_US, send_stage, send_stage, 2);
    assert_paced_step(&mut bdb, TICK_US, send_stage, await_stage, 3);
}

#[test]
fn node_desc_send_errors_are_paced_without_spending_other_budgets() {
    assert_transient_send_errors_are_paced(TclkStage::SendNodeDesc, TclkStage::RetryNodeDesc, TclkStage::AwaitNodeDesc);
}

#[test]
fn request_key_send_errors_are_paced_without_restarting_node_desc() {
    assert_transient_send_errors_are_paced(TclkStage::SendRequestKey, TclkStage::RetryRequestKey, TclkStage::AwaitTclk);
}

#[test]
fn verify_key_send_errors_are_paced_without_restarting_earlier_stages() {
    assert_transient_send_errors_are_paced(
        TclkStage::SendVerifyKey,
        TclkStage::RetryVerifyKey,
        TclkStage::AwaitConfirmKey,
    );
}

#[test]
fn node_desc_retries_never_consume_the_request_or_verify_budgets() {
    let mut bdb = assert_some!(steered_bdb());
    arrive_at_send_node_desc(&mut bdb);

    for sent in 1..=TCLK_MESSAGE_ATTEMPTS {
        assert_eq!(step(&mut bdb), TclkProgress::InProgress);
        assert_eq!(
            bdb.tclk_exchange_stage(),
            Some(TclkStage::AwaitNodeDesc),
            "Node_Desc transmission {sent} must open a response window"
        );
        assert_eq!(
            budgets(&bdb),
            Some((TCLK_MESSAGE_ATTEMPTS - sent, TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS)),
            "only the Node_Desc budget may be spent by a Node_Desc probe"
        );

        // No Node_Desc_rsp arrives: the window expires and *only* the
        // Node_Desc message is retransmitted.
        advance_time(&mut bdb, TCLK_NODE_DESC_TIMEOUT_US);
        assert_eq!(step(&mut bdb), TclkProgress::InProgress);
        assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::SendNodeDesc));
    }

    // The fourth step finds the Node_Desc budget spent and fails strictly.
    assert_eq!(step(&mut bdb), TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure));
    let diagnostics = bdb.steering_diagnostics();
    assert_eq!(diagnostics.node_desc_requests, u16::from(TCLK_MESSAGE_ATTEMPTS));
    assert_eq!(diagnostics.request_key_attempts, 0, "a Node_Desc failure must never emit a Request-Key");
    assert_eq!(diagnostics.verify_key_attempts, 0, "a Node_Desc failure must never emit a Verify-Key");
}

#[test]
fn first_authentication_pass_fits_inside_the_overall_deadline() {
    // One start delay plus one full window per message type is the slowest
    // Trust Center this stack still authenticates with.
    const FIRST_PASS_US: u32 = TCLK_EXCHANGE_START_DELAY_US
        + TCLK_NODE_DESC_TIMEOUT_US
        + TCLK_REQUEST_KEY_TIMEOUT_US
        + TCLK_VERIFY_KEY_TIMEOUT_US;
    const { assert!(FIRST_PASS_US < TCLK_EXCHANGE_DEADLINE_US) };

    let mut bdb = assert_some!(steered_bdb());
    arrive_at_send_node_desc(&mut bdb);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitNodeDesc));

    // Spend one full response window in every stage and confirm the
    // handshake is still alive when the last one opens.
    advance_time(&mut bdb, TCLK_NODE_DESC_TIMEOUT_US - 1);
    set_stage(&mut bdb, TclkStage::SendRequestKey);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitTclk));

    advance_time(&mut bdb, TCLK_REQUEST_KEY_TIMEOUT_US - 1);
    install_unique_tclk(&mut bdb);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::SendVerifyKey));

    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(
        bdb.tclk_exchange_stage(),
        Some(TclkStage::AwaitConfirmKey),
        "the Verify/Confirm window must still open inside the deadline"
    );
    advance_time(&mut bdb, TCLK_VERIFY_KEY_TIMEOUT_US - 1);
    assert_eq!(
        step(&mut bdb),
        TclkProgress::InProgress,
        "a Confirm-Key arriving at the edge of the 5 s window must still count"
    );
}

#[test]
fn the_overall_deadline_fails_even_with_message_budget_left() {
    let mut bdb = assert_some!(steered_bdb());
    set_stage(&mut bdb, TclkStage::AwaitTclk);
    assert_eq!(budgets(&bdb), Some((TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS)));

    advance_time(&mut bdb, TCLK_EXCHANGE_DEADLINE_US);
    assert_eq!(
        step(&mut bdb),
        TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure),
        "the overall deadline is strict \u{2014} it never defers into success"
    );
    assert!(!bdb.tclk_exchange_active());
    assert!(!bdb.is_on_network());
}

#[test]
fn send_node_desc_keeps_an_already_pushed_unique_key_and_verifies_it() {
    let mut bdb = assert_some!(steered_bdb());
    // Some Trust Centers transport the unique key unsolicited right after
    // the join, before we probe the Node Descriptor.
    install_unique_tclk(&mut bdb);
    arrive_at_send_node_desc(&mut bdb);

    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(
        bdb.tclk_exchange_stage(),
        Some(TclkStage::SendVerifyKey),
        "an installed unique key must be proven, not thrown away"
    );
    assert!(unique_tclk_installed(&bdb), "the pushed unique key must survive the Node_Desc stage");
    assert_eq!(
        budgets(&bdb),
        Some((TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS)),
        "skipping the probe must not spend any transmission budget"
    );
    assert_eq!(bdb.steering_diagnostics().node_desc_requests, 0);
}

#[test]
fn a_lost_confirm_key_retransmits_verify_key_and_keeps_the_unique_key() {
    let mut bdb = assert_some!(steered_bdb());
    install_unique_tclk(&mut bdb);
    set_stage(&mut bdb, TclkStage::SendVerifyKey);

    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitConfirmKey));
    assert_eq!(budgets(&bdb), Some((TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS - 1)));

    // The Confirm-Key never arrives.
    advance_time(&mut bdb, TCLK_VERIFY_KEY_TIMEOUT_US);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(
        bdb.tclk_exchange_stage(),
        Some(TclkStage::SendVerifyKey),
        "a lost Confirm-Key retries Verify-Key, never the Node Descriptor"
    );
    assert!(unique_tclk_installed(&bdb), "the unique key must survive a Verify-Key retransmission");
    assert_eq!(
        budgets(&bdb),
        Some((TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS - 1)),
        "retrying Verify-Key must not touch the other message budgets"
    );
    assert_eq!(bdb.steering_diagnostics().node_desc_requests, 0);
}

#[test]
fn a_confirm_key_arriving_after_timeout_before_resend_still_completes() {
    let mut bdb = assert_some!(waiting_for_confirm_key_bdb());

    advance_time(&mut bdb, TCLK_VERIFY_KEY_TIMEOUT_US);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::SendVerifyKey));

    inject_successful_confirm_key(&mut bdb, 0x0000_0300);
    assert_eq!(step(&mut bdb), TclkProgress::Complete);
    assert!(bdb.is_on_network());
    assert_eq!(bdb.steering_diagnostics().confirm_key_successes, 1);
}

#[test]
fn a_confirm_key_before_the_first_verify_key_does_not_complete() {
    let mut bdb = assert_some!(steered_bdb());
    install_unique_tclk(&mut bdb);
    set_stage(&mut bdb, TclkStage::SendVerifyKey);

    inject_successful_confirm_key(&mut bdb, 0x0000_0300);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitConfirmKey));
    assert_eq!(bdb.steering_diagnostics().verify_key_attempts, 1);

    assert_eq!(
        step(&mut bdb),
        TclkProgress::InProgress,
        "the pre-send Confirm-Key must be hidden by the send baseline"
    );
    inject_successful_confirm_key(&mut bdb, 0x0000_0301);
    assert_eq!(step(&mut bdb), TclkProgress::Complete);
}

/// Advance the exchange with a 50 ms application tick until it terminates.
///
/// `None` if it is still running after 20 000 ticks.
fn run_tclk_to_terminal(bdb: &mut BdbLayer<MockMac>) -> Option<TclkProgress> {
    for _ in 0_u32..20_000 {
        match step(bdb) {
            TclkProgress::InProgress => advance_time(bdb, TICK_US),
            terminal @ (TclkProgress::Complete | TclkProgress::Failed(_)) => return Some(terminal),
        }
    }
    None
}

fn waiting_for_confirm_key_bdb() -> Option<BdbLayer<MockMac>> {
    let mut bdb = steered_bdb()?;
    install_unique_tclk(&mut bdb);
    set_stage(&mut bdb, TclkStage::SendVerifyKey);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitConfirmKey));
    Some(bdb)
}

#[test]
fn successful_off_network_steering_broadcasts_permit_joining_before_completion() {
    let mut bdb = assert_some!(waiting_for_confirm_key_bdb());
    bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();

    inject_successful_confirm_key(&mut bdb, 0x0000_0300);
    assert_eq!(step(&mut bdb), TclkProgress::Complete);

    let history = bdb.zdo().nwk().mac().tx_history();
    assert_eq!(history.len(), 2, "completion broadcasts Permit Joining, then the authenticated Device_annce");
    assert_eq!(transmitted_nwk_destination(&bdb, 0), Some(ShortAddress::BROADCAST_ROUTERS_AND_COORDINATOR),);
    assert_eq!(transmitted_nwk_destination(&bdb, 1), Some(ShortAddress::BROADCAST_RX_ON_WHEN_IDLE),);
    assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::Success,);
}

#[test]
fn a_lost_permit_joining_broadcast_does_not_undo_an_authenticated_join() {
    // BDB v3.0.1 §8.2 steps 14–16: the broadcast after a successful
    // Confirm-Key is unacknowledged and has no failure branch; only the
    // link-key procedure itself (step 12) may make the node leave.
    let mut bdb = assert_some!(waiting_for_confirm_key_bdb());
    let mac = bdb.zdo_mut().aps_mut().nwk_mut().mac_mut();
    mac.clear_tx_history();
    mac.set_tx_failures(1);

    inject_successful_confirm_key(&mut bdb, 0x0000_0300);
    assert_eq!(step(&mut bdb), TclkProgress::Complete);
    assert!(bdb.is_on_network());
    assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::Success,);
    assert_eq!(
        transmitted_nwk_destination(&bdb, 0),
        Some(ShortAddress::BROADCAST_RX_ON_WHEN_IDLE),
        "the authenticated Device_annce still follows"
    );

    // On-network steering (§8.1 step 5) has no failure branch for the
    // broadcast either: the router still opens its own association flag.
    let mut on_network = joined_router_bdb();
    on_network.zdo_mut().aps_mut().nwk_mut().mac_mut().set_tx_failures(1);
    assert_eq!(block_on(on_network.steer_on_network()), Ok(()));
    assert!(on_network.zdo().nwk().nib().permit_joining);
    assert_eq!(on_network.attributes().commissioning_status, BdbCommissioningStatus::Success,);
}

fn inject_verify_key_ack(bdb: &mut BdbLayer<MockMac>) {
    let aps_counter = bdb.zdo().aps().security_handshake_stats().last_verify_key_aps_counter;
    let header = ApsHeader {
        frame_control: ApsFrameControl {
            frame_type:      ApsFrameType::Ack.into(),
            delivery_mode:   ApsDeliveryMode::Unicast.into(),
            ack_format:      true,
            security:        false,
            ack_request:     false,
            extended_header: false,
        },
        dst_endpoint: None,
        group_address: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter,
        extended_header: None,
    };
    let frame = assert_some!(serialized_header(&header));
    let mut decrypted = ApsFrameBuffer::new();
    assert!(
        bdb.zdo_mut()
            .aps_mut()
            .process_incoming_aps_frame(
                &frame,
                ShortAddress::COORDINATOR,
                ShortAddress::new(TEST_SHORT_ADDR),
                200,
                IncomingNwkSecurity::new(true, Some(TEST_TC_IEEE)),
                &mut decrypted,
            )
            .is_none()
    );
}

#[test]
fn a_verify_key_ack_never_completes_the_tclk_exchange() {
    let mut bdb = assert_some!(waiting_for_confirm_key_bdb());
    inject_verify_key_ack(&mut bdb);

    assert_eq!(
        run_tclk_to_terminal(&mut bdb),
        Some(TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure))
    );
    assert!(!bdb.is_on_network());
    assert_eq!(bdb.steering_diagnostics().confirm_key_successes, 0);
}

/// Feed the APS layer an **unauthenticated** Confirm-Key refusal — the
/// frame any device within radio range can fabricate, since it carries no
/// APS security at all.
fn inject_forged_confirm_key(bdb: &mut BdbLayer<MockMac>) {
    let command = confirm_key_command(0x01, bdb.zdo().aps().nwk().nib().ieee_address);
    let mut frame = assert_some!(serialized_header(&command_header(false, 0x52)));
    assert_ok!(frame.extend_from_slice(&command));

    let mut decrypted = ApsFrameBuffer::new();
    assert!(
        bdb.zdo_mut()
            .aps_mut()
            .process_incoming_aps_frame(
                &frame,
                ShortAddress::COORDINATOR,
                ShortAddress::new(TEST_SHORT_ADDR),
                200,
                IncomingNwkSecurity::new(true, Some(TEST_TC_IEEE)),
                &mut decrypted,
            )
            .is_none()
    );
    assert_eq!(
        bdb.zdo().aps().security_handshake_stats().confirm_key_ignored,
        1,
        "the forged frame must be visible as ignored, not as an exchange event"
    );
}

/// A Confirm-Key that never authenticated must not be able to steer
/// commissioning. Before the APS authentication gate, a forged refusal
/// could move the rejection counter and make the device leave.
#[test]
fn a_forged_confirm_key_cannot_force_the_device_off_the_network() {
    let mut bdb = assert_some!(waiting_for_confirm_key_bdb());

    inject_forged_confirm_key(&mut bdb);

    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitConfirmKey));
    assert!(bdb.is_on_network(), "the forged refusal must never cause a leave");
    assert!(unique_tclk_installed(&bdb));
    assert_eq!(
        bdb.steering_diagnostics().confirm_key_rejections,
        0,
        "an unauthenticated frame is not a Trust Center verdict"
    );
}

#[test]
fn a_missing_confirm_key_fails_strictly() {
    let mut bdb = assert_some!(waiting_for_confirm_key_bdb());
    assert_eq!(
        run_tclk_to_terminal(&mut bdb),
        Some(TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure))
    );
    assert!(!bdb.is_on_network());
}

#[test]
fn a_rejected_confirm_key_paces_verify_retry_and_keeps_the_unique_key() {
    let mut bdb = assert_some!(steered_bdb());
    install_unique_tclk(&mut bdb);
    set_stage(&mut bdb, TclkStage::SendVerifyKey);

    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitConfirmKey));
    assert_eq!(bdb.steering_diagnostics().verify_key_attempts, 1);
    assert_eq!(budgets(&bdb), Some((TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS - 1)));

    inject_rejected_confirm_key(&mut bdb, 0x0000_0400);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::RetryVerifyKey));

    // A rejection received immediately after Verify-Key must not burn the
    // remaining Verify budget on the next four 50 ms ticks.
    for _ in 0_u32..4 {
        advance_time(&mut bdb, TICK_US);
        assert_eq!(step(&mut bdb), TclkProgress::InProgress);
        assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::RetryVerifyKey));
        assert_eq!(bdb.steering_diagnostics().verify_key_attempts, 1);
        assert_eq!(budgets(&bdb), Some((TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS - 1)));
        assert!(unique_tclk_installed(&bdb));
        assert!(bdb.is_on_network());
    }

    advance_time(&mut bdb, TICK_US);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::SendVerifyKey));
    advance_time(&mut bdb, TICK_US);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitConfirmKey));
    assert_eq!(bdb.steering_diagnostics().verify_key_attempts, 2);
    assert_eq!(bdb.steering_diagnostics().node_desc_requests, 0);
    assert_eq!(bdb.steering_diagnostics().request_key_attempts, 0);
    assert!(unique_tclk_installed(&bdb));
    assert!(bdb.is_on_network());
}

#[test]
fn an_exhausted_verify_budget_requests_a_replacement_key_then_fails() {
    let mut bdb = assert_some!(steered_bdb());
    install_unique_tclk(&mut bdb);
    set_stage(&mut bdb, TclkStage::SendVerifyKey);
    assert_some!(bdb.tclk_exchange.as_mut()).verify_key_budget = 0;

    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(
        bdb.tclk_exchange_stage(),
        Some(TclkStage::SendRequestKey),
        "an unconfirmed key is replaced by a fresh Request-Key"
    );
    assert!(!unique_tclk_installed(&bdb), "the stale unconfirmed key is cleared only when a replacement is requested");
    assert_eq!(
        budgets(&bdb),
        Some((TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS, TCLK_MESSAGE_ATTEMPTS)),
        "a new key establishment restores the Verify-Key budget"
    );

    // Without a Request-Key transmission left, the same situation is a
    // strict terminal failure instead.
    install_unique_tclk(&mut bdb);
    set_stage(&mut bdb, TclkStage::SendVerifyKey);
    {
        let exchange = assert_some!(bdb.tclk_exchange.as_mut());
        exchange.verify_key_budget = 0;
        exchange.request_key_budget = 0;
    };
    assert_eq!(step(&mut bdb), TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure));
    assert!(!bdb.is_on_network());
}

#[test]
fn terminal_failure_leaves_the_network_before_local_cleanup() {
    let mut bdb = assert_some!(steered_bdb());
    set_stage(&mut bdb, TclkStage::SendNodeDesc);
    assert_some!(bdb.tclk_exchange.as_mut()).node_desc_budget = 0;
    assert!(bdb.zdo().nwk().is_joined());

    assert_eq!(step(&mut bdb), TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure));

    let history = bdb.zdo().nwk().mac().tx_history();
    let leave = assert_some!(
        history
            .iter()
            .find_map(|record| NwkHeader::parse(record.payload.as_slice()))
            .map(|(header, _)| header)
            .filter(|header| header.frame_control.frame_type == u8::from(NwkFrameType::Command)),
        "a failed initial authentication must send a NWK Leave"
    );
    assert!(leave.frame_control.security, "the Leave must be NWK-secured with the network key");
    assert_eq!(leave.src_addr, ShortAddress::new(TEST_SHORT_ADDR));
    assert!(!bdb.zdo().nwk().is_joined());
    assert!(!bdb.is_on_network());
    assert!(
        bdb.zdo().aps().security().find_key(&TEST_TC_IEEE, ApsKeyType::TrustCenterLinkKey).is_none(),
        "local security material must be cleaned up after the Leave"
    );
}

#[test]
fn terminal_failure_falls_back_to_a_local_reset_when_leave_fails() {
    // Not joined: the secured Leave cannot be sent, so the local stack must
    // still be reset instead of lingering half-commissioned.
    let mut bdb = test_bdb();
    bdb.arm_tclk_exchange_for_test(ShortAddress::COORDINATOR, TEST_TC_IEEE);
    assert!(!bdb.zdo().nwk().is_joined());
    set_stage(&mut bdb, TclkStage::SendNodeDesc);
    assert_some!(bdb.tclk_exchange.as_mut()).node_desc_budget = 0;

    assert_eq!(step(&mut bdb), TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure));
    assert!(!bdb.is_on_network());
    assert_eq!(mac_short_address(&bdb), Some(0xFFFF), "the MAC must be reset when the Leave could not be sent");
}

#[test]
fn advance_without_armed_exchange_reports_complete() {
    let mut bdb = test_bdb();
    assert!(!bdb.tclk_exchange_active());
    assert_eq!(block_on(bdb.advance_tclk_exchange(None)), TclkProgress::Complete);
}

#[test]
fn completed_tclk_exchange_reannounces_authenticated_device() {
    let mut bdb = assert_some!(steerable_bdb());
    let mut announce = ScriptedAnnce::failing(0);
    let mut persistence = TestPersistence::default();

    assert_eq!(block_on(bdb.network_steering_with_announce_for_test(&mut persistence, &mut announce)), Ok(()));
    bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();
    let counter_before = bdb.zdo().nwk().nib().outgoing_frame_counter;
    assert_some!(bdb.tclk_exchange.as_mut()).stage = TclkStage::Complete;

    assert_eq!(block_on(bdb.advance_tclk_exchange(Some(&mut persistence))), TclkProgress::Complete);
    assert!(!bdb.tclk_exchange_active());
    assert!(
        bdb.zdo().nwk().nib().outgoing_frame_counter > counter_before,
        "the post-authentication announcement must consume a fresh NWK counter"
    );
    let history = bdb.zdo().nwk().mac().tx_history();
    assert_eq!(history.len(), 1, "commissioning completion must emit one authenticated Device_annce");
    let announcement = assert_some!(history.first());
    assert_eq!(announcement.dst, MacAddress::Short(PanId::new(TEST_PAN_ID), ShortAddress::COORDINATOR));
    assert!(announcement.ack_requested);
    let (header, _) = assert_some!(NwkHeader::parse(announcement.payload.as_slice()));
    assert_eq!(header.src_addr, ShortAddress::new(TEST_SHORT_ADDR));
    assert_eq!(header.dst_addr, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE);
}

/// A plain NWK data frame as relayed by the parent.
///
/// The steering key-wait loop treats any frame that leaves an active NWK
/// key installed as the Transport-Key hit, so this frame plus the
/// pre-installed key models "Transport-Key received" without a
/// coordinator-side CCM* encryptor in the unit test.
fn parent_relayed_frame() -> Option<heapless::Vec<u8, 32>> {
    let header = NwkHeader {
        frame_control:     NwkFrameControl {
            frame_type:           NwkFrameType::Data.into(),
            protocol_version:     0x02,
            discover_route:       0,
            multicast:            false,
            security:             false,
            source_route:         false,
            dst_ieee_present:     false,
            src_ieee_present:     false,
            end_device_initiator: false,
        },
        dst_addr:          ShortAddress::new(TEST_SHORT_ADDR),
        src_addr:          ShortAddress::COORDINATOR,
        radius:            30,
        seq_number:        1,
        dst_ieee:          None,
        src_ieee:          None,
        multicast_control: None,
        source_route:      None,
    };
    let mut buf = [0_u8; 32];
    let header_len = header.serialize(&mut buf);
    // APS data frame addressed to an endpoint this node does not host.
    let aps = [0x00_u8, 0x01, 0x00, 0x00, 0x04, 0x01, 0x01, 0x2A];
    let mut frame = heapless::Vec::from_slice(buf.get(..header_len)?).ok()?;
    frame.extend_from_slice(&aps).ok()?;
    Some(frame)
}

/// Sleepy end device parked one poll away from a joinable coordinator.
fn steerable_bdb() -> Option<BdbLayer<MockMac>> {
    let mut bdb = test_bdb();
    bdb.zdo_mut().aps_mut().nwk_mut().set_rx_on_when_idle(false);
    {
        let mac = bdb.zdo_mut().aps_mut().nwk_mut().mac_mut();
        mac.add_beacon(PanDescriptor {
            channel:         TEST_CHANNEL,
            coord_address:   MacAddress::Short(PanId::new(TEST_PAN_ID), ShortAddress::COORDINATOR),
            superframe_spec: SuperframeSpec { association_permit: true, pan_coordinator: true, ..Default::default() },
            lqi:             200,
            security_use:    false,
            zigbee_beacon:   ZigbeeBeaconPayload {
                protocol_id:         0,
                stack_profile:       2,
                protocol_version:    2,
                router_capacity:     true,
                device_depth:        0,
                end_device_capacity: true,
                extended_pan_id:     [0xBB; 8],
                tx_offset:           [0xFF; 3],
                update_id:           0,
            },
        });
        mac.set_associate_response(MlmeAssociateConfirm {
            short_address: ShortAddress::new(TEST_SHORT_ADDR),
            status:        AssociationStatus::Success,
        });
        let frame = parent_relayed_frame()?;
        mac.enqueue_poll_response(MacFrame::from_slice(&frame)?);
    };
    // Model the Trust Center having transported the network key and having
    // been recorded as the Trust Center by that exchange.
    bdb.zdo_mut().aps_mut().nwk_mut().security_mut().set_network_key(TEST_NETWORK_KEY, 0);
    bdb.zdo_mut().aps_mut().nwk_mut().nib_mut().security_enabled = true;
    bdb.zdo_mut().aps_mut().aib_mut().aps_trust_center_address = TEST_TC_IEEE;
    Some(bdb)
}

fn distributed_steerable_bdb() -> Option<BdbLayer<MockMac>> {
    let mut bdb = steerable_bdb()?;
    bdb.zdo_mut().aps_mut().aib_mut().aps_trust_center_address = [0xFF; 8];
    Some(bdb)
}

/// An abandoned initial commissioning forgets the Trust Center, so the
/// next steering can join a network with another one.
#[test]
fn abandoned_initial_commissioning_forgets_the_trust_center() {
    let mut bdb = assert_some!(steerable_bdb());
    assert_eq!(bdb.zdo().aps().aib().aps_trust_center_address, TEST_TC_IEEE);
    bdb.abandon_initial_commissioning();
    assert_eq!(bdb.zdo().aps().aib().aps_trust_center_address, [0; 8]);
    assert!(!bdb.zdo().aps().aib().aps_designated_coordinator);
    assert!(!bdb.is_on_network());
}

/// The MAC's `macShortAddress`; `None` if the PIB read fails.
fn mac_short_address(bdb: &BdbLayer<MockMac>) -> Option<u16> {
    if let Ok(PibValue::ShortAddress(addr)) =
        block_on(bdb.zdo().aps().nwk().mac().mlme_get(PibAttribute::MacShortAddress))
    {
        Some(addr.get())
    } else {
        None
    }
}

fn assert_counters_never_rewound(announce: &ScriptedAnnce) {
    let mut previous: Option<u32> = None;
    for observation in &announce.observations {
        assert!(observation.network_key_installed, "the transported network key must survive an announce retry");
        assert_eq!(observation.short_address, TEST_SHORT_ADDR, "the joined identity must survive an announce retry");
        assert_eq!(observation.announced_address, TEST_SHORT_ADDR);
        assert_eq!(observation.announced_ieee, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],);
        if let Some(earlier) = previous {
            assert!(
                observation.outgoing_frame_counter > earlier,
                "each announce attempt must consume a fresh outgoing NWK \
                 frame counter ({} <= {})",
                observation.outgoing_frame_counter,
                earlier,
            );
        }
        previous = Some(observation.outgoing_frame_counter);
    }
}

fn assert_retry_spacing(announce: &ScriptedAnnce) {
    for (earlier, later) in announce.observations.iter().zip(announce.observations.iter().skip(1)) {
        assert_eq!(
            later.monotonic_micros.wrapping_sub(earlier.monotonic_micros),
            DEVICE_ANNCE_RETRY_INTERVAL_US,
            "announce retries must be eight seconds apart"
        );
    }
}

#[test]
fn device_annce_retry_policy_is_five_attempts_eight_seconds_apart() {
    assert_eq!(DEVICE_ANNCE_ATTEMPTS, 5);
    assert_eq!(DEVICE_ANNCE_RETRY_INTERVAL_US, 8_000_000);
    assert_eq!(
        u32::from(DEVICE_ANNCE_RETRY_SLICES) * DEVICE_ANNCE_RETRY_SLICE_US,
        DEVICE_ANNCE_RETRY_INTERVAL_US,
        "the bounded slice budget must cover exactly one retry interval"
    );
}

#[test]
fn device_annce_failures_retry_without_rescanning_or_reassociating() {
    let mut bdb = assert_some!(steerable_bdb());
    let mut announce = ScriptedAnnce::failing(3);
    let mut persistence = TestPersistence::default();

    let result = block_on(bdb.network_steering_with_announce_for_test(&mut persistence, &mut announce));

    assert_eq!(result, Ok(()), "a later announce success must commission");
    assert_eq!(announce.attempts, 4, "the announce must be retried until it succeeds");
    assert_counters_never_rewound(&announce);
    assert_retry_spacing(&announce);
    assert!(persistence.network_reserved.is_some(), "network security must be durably reserved before announcing");

    let diagnostics = bdb.steering_diagnostics();
    assert_eq!(diagnostics.scan_requests, 1, "a failed announce must not trigger another scan");
    assert_eq!(diagnostics.join_attempts, 1, "a failed announce must not trigger another MAC association");
    assert_eq!(diagnostics.join_successes, 1);
    assert!(diagnostics.transport_key_received);
    assert_eq!(diagnostics.assigned_address, TEST_SHORT_ADDR);
    assert_eq!(
        diagnostics.poll_attempts,
        1 + 3 * DEVICE_ANNCE_RETRY_SLICES,
        "each retry gap must be spent servicing the parent link"
    );

    assert_eq!(
        mac_short_address(&bdb),
        Some(TEST_SHORT_ADDR),
        "the MAC association must be left untouched by announce retries"
    );
    assert_eq!(bdb.zdo().nwk().nib().network_address.get(), TEST_SHORT_ADDR, "the assigned identity must be retained");
    assert!(bdb.zdo().nwk().security().active_key().is_some());

    assert!(bdb.is_on_network(), "a successful announce brings the network up");
    assert!(bdb.tclk_exchange_active(), "a successful announce must arm the unique-TCLK exchange");
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::StartDelay));
}

#[test]
fn device_annce_arms_network_up_and_tclk_exchange_exactly_once() {
    let mut bdb = assert_some!(steerable_bdb());
    let mut announce = ScriptedAnnce::failing(2);
    let mut persistence = TestPersistence::default();

    assert_eq!(block_on(bdb.network_steering_with_announce_for_test(&mut persistence, &mut announce)), Ok(()));

    assert_eq!(announce.attempts, 3);
    assert_retry_spacing(&announce);
    assert_eq!(announce.observations.len(), 3, "no announce attempt may be issued after the successful one");
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::StartDelay));
    // Exactly one exchange is armed: taking it leaves nothing behind.
    assert_eq!(block_on(bdb.advance_tclk_exchange(None)), TclkProgress::InProgress);
    assert_eq!(bdb.steering_diagnostics().join_attempts, 1);
}

#[test]
fn device_annce_budget_exhaustion_fails_commissioning_explicitly() {
    let mut bdb = assert_some!(steerable_bdb());
    let mut announce = ScriptedAnnce::always_failing();
    let mut persistence = TestPersistence::default();
    let mut expected_key = bdb.zdo().nwk().security().active_key().map(|entry| entry.key);

    let result = block_on(bdb.network_steering_with_announce_for_test(&mut persistence, &mut announce));

    assert_eq!(
        result,
        Err(BdbStatus::SteeringFailure),
        "an exhausted announce budget must fail commissioning explicitly"
    );
    assert_eq!(announce.attempts, DEVICE_ANNCE_ATTEMPTS, "the announce budget must be spent exactly once");
    assert_counters_never_rewound(&announce);
    assert_retry_spacing(&announce);
    assert!(persistence.network_reserved.is_some(), "retry exhaustion must not bypass the durable counter reservation");
    assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::NoNetwork,);

    let diagnostics = bdb.steering_diagnostics();
    assert_eq!(diagnostics.scan_requests, 1, "an exhausted announce budget must not rescan");
    assert_eq!(diagnostics.join_attempts, 1, "an exhausted announce budget must not re-associate");
    assert_eq!(
        diagnostics.poll_attempts,
        1 + 4 * DEVICE_ANNCE_RETRY_SLICES,
        "four retry gaps must be spent servicing the parent link"
    );

    assert!(!bdb.is_on_network(), "commissioning failed, so the node must not claim to be on a network");
    assert!(!bdb.tclk_exchange_active(), "no unique-TCLK exchange may be armed after an announce failure");
    assert_eq!(
        mac_short_address(&bdb),
        Some(TEST_SHORT_ADDR),
        "association must be preserved for the caller to decide the next step"
    );
    assert_eq!(bdb.zdo().nwk().nib().network_address.get(), TEST_SHORT_ADDR);
    let retained_key = bdb.zdo().nwk().security().active_key().map(|entry| entry.key);
    assert_eq!(
        retained_key,
        expected_key.take(),
        "the transported network key must not be discarded on announce failure"
    );
}

#[test]
fn distributed_join_commits_without_starting_a_tclk_exchange() {
    let mut bdb = assert_some!(distributed_steerable_bdb());
    let mut announce = ScriptedAnnce::failing(0);
    let mut persistence = TestPersistence::default();

    assert_eq!(block_on(bdb.network_steering_with_announce_for_test(&mut persistence, &mut announce)), Ok(()));
    assert_eq!(bdb.attributes().node_join_link_key_type, NodeJoinLinkKeyType::DistributedSecurityGlobalLinkKey);
    assert_eq!(assert_some!(persistence.network_reserved, "network state is reserved").trust_center_address, [0xFF; 8]);
    assert!(persistence.distributed_committed);
    assert!(!bdb.tclk_exchange_active());
    assert!(bdb.is_on_network());
    assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::Success);
}

#[test]
fn pre_r21_commits_configured_default_trust_center_key() {
    let tc_ieee = [0xAA; 8];
    let mut bdb = assert_some!(steered_bdb());
    bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();
    let expected_key = *bdb.zdo().aps().security().default_tc_link_key();
    let mut exchange = TclkExchange::new(ShortAddress::COORDINATOR, tc_ieee, 0);
    let mut persistence = TestPersistence::default();

    assert_eq!(block_on(bdb.finalize_pre_r21(&mut exchange, Some(&mut persistence))), TclkProgress::Complete);
    assert_eq!(
        persistence.reserved,
        Some(TrustCenterLinkKeyState {
            partner_address: tc_ieee,
            key: expected_key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        })
    );
    assert_eq!(assert_some!(persistence.committed).outgoing_frame_counter, 0x400);
    let stored = assert_some!(bdb.zdo().aps().security().find_key(&tc_ieee, ApsKeyType::TrustCenterLinkKey));
    assert_eq!(stored.key, expected_key);
    assert_eq!(stored.outgoing_frame_counter, 0x400);
    assert_eq!(stored.outgoing_frame_counter_limit, 0x800);
}

fn steer(bdb: &mut BdbLayer<MockMac>) -> Result<(), BdbStatus> {
    let mut announce = ScriptedAnnce::failing(0);
    let mut persistence = TestPersistence::default();
    block_on(bdb.network_steering_with_announce_for_test(&mut persistence, &mut announce))
}

fn install_tc_key_pair(bdb: &mut BdbLayer<MockMac>, key: [u8; 16]) {
    assert_ok!(bdb.zdo_mut().aps_mut().security_mut().add_key(ApsLinkKeyEntry {
        partner_address: TEST_TC_IEEE,
        key,
        key_type: ApsKeyType::TrustCenterLinkKey,
        outgoing_frame_counter: 0,
        outgoing_frame_counter_limit: 0x100,
        incoming_frame_counter: 0,
        incoming_frame_counter_valid: false,
    }));
}

#[test]
fn global_key_join_reports_the_key_actually_used_not_tc_policy() {
    let mut bdb = assert_some!(steerable_bdb());
    // bdbJoinUsesInstallCodeKey is Trust Center policy; it must not make
    // a joiner claim an install-code key it did not use.
    bdb.attributes_mut().join_uses_install_code_key = true;

    assert_eq!(steer(&mut bdb), Ok(()));
    assert_eq!(bdb.attributes().node_join_link_key_type, NodeJoinLinkKeyType::DefaultGlobalTrustCenterLinkKey);
}

#[test]
fn install_code_join_requests_and_verifies_a_unique_key() {
    let mut bdb = assert_some!(steerable_bdb());
    #[cfg(feature = "install-code")]
    {
        assert_eq!(bdb.set_install_code(&INSTALL_CODE[..17]), Err(zigbee_crypto::InstallCodeError::InvalidLength));
        assert_eq!(bdb.set_install_code(&INSTALL_CODE), Ok(()));
    };
    #[cfg(not(feature = "install-code"))]
    bdb.set_preconfigured_tc_link_key(INSTALL_CODE_KEY);
    assert_eq!(*bdb.zdo().aps().security().default_tc_link_key(), INSTALL_CODE_KEY);

    assert_eq!(steer(&mut bdb), Ok(()));
    assert_eq!(bdb.attributes().node_join_link_key_type, NodeJoinLinkKeyType::InstallCodeDerivedPreconfiguredLinkKey);
    assert_eq!(assert_some!(bdb.tclk_exchange.as_ref()).join_link_key, INSTALL_CODE_KEY);

    // Even with the install-code key recorded as the TC key-pair entry,
    // the initial key is not a replacement: BDB v3.0.1 §10.2.5 requires
    // Node_Desc → Request-Key → Verify-Key, because a Trust Center does
    // not accept Verify-Key for the initial key.
    install_tc_key_pair(&mut bdb, INSTALL_CODE_KEY);
    bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();
    arrive_at_send_node_desc(&mut bdb);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitNodeDesc));
    assert_eq!(bdb.steering_diagnostics().node_desc_requests, 1);

    // A Trust Center-issued replacement is then verified.
    install_tc_key_pair(&mut bdb, TEST_UNIQUE_TCLK);
    set_stage(&mut bdb, TclkStage::AwaitTclk);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::SendVerifyKey));

    bdb.clear_install_code();
    assert_eq!(*bdb.zdo().aps().security().default_tc_link_key(), DEFAULT_TC_LINK_KEY);
}

#[test]
fn preprovisioned_tc_key_pair_is_install_code_derived_and_restored_on_retry() {
    let mut bdb = assert_some!(steerable_bdb());
    install_tc_key_pair(&mut bdb, INSTALL_CODE_KEY);

    assert_eq!(steer(&mut bdb), Ok(()));
    assert_eq!(bdb.attributes().node_join_link_key_type, NodeJoinLinkKeyType::InstallCodeDerivedPreconfiguredLinkKey);
    // The pre-provisioned key is the *initial* key, not a replacement:
    // the exchange must probe and request instead of verifying it.
    arrive_at_send_node_desc(&mut bdb);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitNodeDesc));

    let exchange = assert_some!(bdb.tclk_exchange.take());
    assert_eq!(exchange.join_link_key, INSTALL_CODE_KEY);

    // An unconfirmed replacement is rolled back to the join key, not
    // deleted, so the Trust Center's next Transport-Key stays readable.
    install_tc_key_pair(&mut bdb, TEST_UNIQUE_TCLK);
    bdb.clear_unconfirmed_tc_link_key(&exchange);
    assert_eq!(
        bdb.zdo().aps().security().find_key(&TEST_TC_IEEE, ApsKeyType::TrustCenterLinkKey).map(|entry| entry.key),
        Some(INSTALL_CODE_KEY)
    );
}

#[test]
fn unusable_join_security_resets_the_association() {
    let mut bdb = assert_some!(steerable_bdb());
    // No Trust Center identity was recorded by the key exchange.
    bdb.zdo_mut().aps_mut().aib_mut().aps_trust_center_address = [0; 8];

    assert_eq!(steer(&mut bdb), Err(BdbStatus::SteeringFailure));
    assert!(!bdb.zdo().nwk().is_joined());
    assert!(!bdb.is_on_network());
    assert!(!bdb.tclk_exchange_active());
    assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::NoNetwork);
}

#[test]
fn cbke_exchange_method_is_rejected_before_joining() {
    let mut bdb = assert_some!(steerable_bdb());
    bdb.attributes_mut().tc_link_key_exchange_method = TcLinkKeyExchangeMethod::CertificateBasedKeyExchange;

    assert_eq!(steer(&mut bdb), Err(BdbStatus::TrustCenterLinkKeyExchangeFailure));
    assert!(!bdb.zdo().nwk().is_joined());
    assert_eq!(bdb.steering_diagnostics().join_attempts, 0);
    assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::TcLinkKeyExchangeFailure);
}

#[test]
fn configured_attempts_max_bounds_the_exchange_and_is_reported() {
    let mut bdb = assert_some!(steerable_bdb());
    bdb.attributes_mut().tc_link_key_exchange_attempts_max = 1;
    assert_eq!(steer(&mut bdb), Ok(()));
    assert_eq!(budgets(&bdb), Some((1, 1, 1)));

    arrive_at_send_node_desc(&mut bdb);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitNodeDesc));
    assert_eq!(bdb.attributes().tc_link_key_exchange_attempts, 0);

    set_stage(&mut bdb, TclkStage::SendRequestKey);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitTclk));
    assert_eq!(bdb.attributes().tc_link_key_exchange_attempts, 1);
}

#[test]
fn discarding_an_armed_exchange_releases_its_zdo_slot() {
    let mut bdb = assert_some!(steered_bdb());
    arrive_at_send_node_desc(&mut bdb);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.tclk_exchange_stage(), Some(TclkStage::AwaitNodeDesc));
    assert_eq!(bdb.zdo().pending_count(), 1);

    bdb.reset_attributes();
    assert!(!bdb.tclk_exchange_active());
    assert_eq!(bdb.zdo().pending_count(), 0);
}

#[test]
fn restarting_steering_releases_the_previous_exchange_slot() {
    let mut bdb = assert_some!(steered_bdb());
    arrive_at_send_node_desc(&mut bdb);
    assert_eq!(step(&mut bdb), TclkProgress::InProgress);
    assert_eq!(bdb.zdo().pending_count(), 1);

    // On-network steering replaces the exchange; its slot must not leak.
    assert_eq!(block_on(bdb.network_steering()), Ok(()));
    assert_eq!(bdb.zdo().pending_count(), 0);
}
