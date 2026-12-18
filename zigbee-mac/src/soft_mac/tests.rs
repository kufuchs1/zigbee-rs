extern crate std;

use super::*;
#[cfg(feature = "rx-rssi")]
use crate::RSSI_UNKNOWN_DBM;
use crate::{
    AddressMode,
    CapabilityInfo,
    DisassociateReason,
    MAX_PHY_FRAME_LEN,
    MacCommandEvent,
    MlmeAssociateResponseDelivery,
    MlmeBeaconResponse,
    MlmeDataRequestIndication,
    MlmeOrphanResponse,
    PhyCapabilities,
    TxOptions,
    frames::{build_orphan_notification, parse_coordinator_realignment_orphan_response},
    pib,
};
use core::{
    any::TypeId,
    future::Future,
    marker::PhantomData,
    task::{Context, Poll, Waker},
};
use std::{pin::pin, thread};
use zigbee_crypto::{Aes128Forward, AesKey, ForwardAesProvider, SoftwareAes128};
use zigbee_types::{ChannelMask, PanId, ShortAddress};

/// The child of the parent tests.
const CHILD: [u8; 8] = [0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8];
/// The short address the parent tests give `CHILD`.
const CHILD_SHORT: ShortAddress = ShortAddress::new(0x4321);
/// A Beacon Request (broadcast, no PAN): a frame a sniffer hears that this
/// MAC would never indicate.
const FOREIGN_FRAME_BEACON_REQUEST: &[u8] = &[0x03, 0x08, 0x55, 0xFF, 0xFF, 0xFF, 0xFF, 0x07];
/// A data frame on another PAN, likewise.
const FOREIGN_FRAME_DATA: &[u8] = &[0x41, 0x88, 0x10, 0x11, 0x11, 0x22, 0x22, 0x00, 0x00, 0xAB];
/// The extended address of every core under test.
const IEEE: [u8; 8] = [0x02, 1, 2, 3, 4, 5, 6, 7];
/// The PAN of the parent tests.
const PAN: PanId = PanId::new(0x1234);
/// The short address of the parent under test.
const ROUTER: ShortAddress = ShortAddress::new(0x0001);
/// `parent_core`'s own short address.
#[cfg(feature = "rx-retransmission-filter")]
const TO_ROUTER: u16 = 0x0001;

/// A parent core on a `TestPhy` with the `POLL_ACK_REPORT` `REPORT`.
type ParentCoreOf<const REPORT: u8> = Core<TestPhy<SoftwareTx, false, 0, REPORT>, Parent<4, 2, 2>, 4>;
/// A parent core on a `TestPhy` that does not vouch for its auto-ACK marks.
type ParentCore = ParentCoreOf<0>;
/// The ACK-mark report of two auto-acknowledged polls, as `(mark,
/// ack_frame_pending)`, and whether the MAC sent no ACK of its own.
type AutoAcked = ([(bool, Option<bool>); 2], bool);

/// A scripted radio.
///
/// `T`: transmit offload marker. `FALLBACK` = `POLL_EXTENDED_FALLBACK`.
/// `POWER` = `DEFAULT_TX_POWER_DBM`. `REPORT` = `POLL_ACK_REPORT` (0
/// `Unknown`, 1 `MarkedClear`, 2 `Exact`).
struct TestPhy<T: TxOffload = SoftwareTx, const FALLBACK: bool = false, const POWER: i8 = 0, const REPORT: u8 = 0> {
    /// The result of every `send_ack`.
    ack_result:         Result<(), PhyError>,
    /// The capabilities the PHY reports.
    capabilities:       PhyCapabilities,
    /// The current channel.
    channel:            u8,
    /// Time spent in `delay_micros`.
    delayed_us:         u32,
    /// The number of `delay_micros` calls.
    delays:             u8,
    /// The result of every `energy_detect`.
    energy:             Result<u8, PhyError>,
    /// `duration_us` of every `energy_detect` call.
    energy_windows:     heapless::Vec<u32, 8>,
    /// A channel `set_channel` refuses.
    fail_channel:       Option<u8>,
    /// The current address filter.
    filter:             Option<PhyAddressFilter>,
    /// The number of `transmit_without_cca` calls.
    forced_tx:          u8,
    /// Every `set_ack_frame_pending` call.
    hw_pending:         heapless::Vec<(MacAddress, bool), 8>,
    /// Whether `clear_ack_frame_pending` was called.
    hw_pending_cleared: bool,
    /// The last transmitted frame.
    last_tx:            heapless::Vec<u8, MAX_PHY_FRAME_LEN>,
    /// The mock clock.
    now_us:             u32,
    /// The transmit offload marker.
    offload:            PhantomData<T>,
    /// Every `transmit_offloaded` call.
    offload_calls:      heapless::Vec<(bool, TxParams), 8>,
    /// The results of the offloaded transmissions, `Ok(None)` when empty.
    offload_results:    heapless::Deque<Result<Option<AckResult>, PhyError>, 8>,
    /// Runtime data-poll response window, if overridden.
    poll_wait_us:       Option<u32>,
    /// The frames `receive` hands out, a timeout when empty.
    rx_frames:          heapless::Deque<Result<Option<PhyRxFrame>, PhyError>, 8>,
    /// The last `set_rx_on_when_idle`.
    rx_on_when_idle:    Option<bool>,
    /// `timeout_us` of every `receive` call.
    rx_timeouts:        heapless::Vec<u32, 8>,
    /// Every acknowledgement sent, as `(sequence, frame_pending)`.
    sent_acks:          heapless::Vec<(u8, bool), 8>,
    /// The number of `try_transmit` calls.
    tx_attempts:        u8,
    /// Mock time that one `try_transmit` takes.
    tx_duration_us:     u32,
    /// The current TX power.
    tx_power:           i8,
    /// The results of `try_transmit`, `Ok(())` when empty.
    tx_results:         heapless::Deque<Result<(), PhyError>, 8>,
}

impl<T: TxOffload, const FALLBACK: bool, const POWER: i8, const REPORT: u8> TestPhy<T, FALLBACK, POWER, REPORT> {
    /// An idle radio on no channel that reports nothing.
    fn new() -> Self {
        Self {
            ack_result:         Ok(()),
            capabilities:       PhyCapabilities { tx_power_min: -8, tx_power_max: 4, ..Default::default() },
            channel:            0,
            delayed_us:         0,
            delays:             0,
            energy:             Ok(0),
            energy_windows:     heapless::Vec::new(),
            fail_channel:       None,
            filter:             None,
            forced_tx:          0,
            hw_pending:         heapless::Vec::new(),
            hw_pending_cleared: false,
            last_tx:            heapless::Vec::new(),
            now_us:             123,
            offload:            PhantomData,
            offload_calls:      heapless::Vec::new(),
            offload_results:    heapless::Deque::new(),
            poll_wait_us:       None,
            rx_frames:          heapless::Deque::new(),
            rx_on_when_idle:    None,
            rx_timeouts:        heapless::Vec::new(),
            sent_acks:          heapless::Vec::new(),
            tx_attempts:        0,
            tx_duration_us:     0,
            tx_power:           i8::MIN,
            tx_results:         heapless::Deque::new(),
        }
    }

    /// Record `frame` as the last transmitted frame.
    fn record_tx(&mut self, frame: &[u8]) -> Result<(), PhyError> {
        self.last_tx.clear();
        self.last_tx.extend_from_slice(frame).or(Err(PhyError::FrameTooLong))
    }
}

#[expect(clippy::arbitrary_source_item_ordering, reason = "rustfmt puts associated types first")]
impl<T: TxOffload + 'static, const FALLBACK: bool, const POWER: i8, const REPORT: u8> RadioPhy
    for TestPhy<T, FALLBACK, POWER, REPORT>
{
    type Tx = T;

    const DEFAULT_TX_POWER_DBM: i8 = POWER;
    const POLL_ACK_REPORT: PollAckReport = match REPORT {
        1 => PollAckReport::MarkedClear,
        2 => PollAckReport::Exact,
        _ => PollAckReport::Unknown,
    };
    const POLL_EXTENDED_FALLBACK: bool = FALLBACK;
    const TX_WITHOUT_CCA: bool = true;

    fn capabilities(&self) -> PhyCapabilities { self.capabilities }

    fn clear_ack_frame_pending(&mut self) { self.hw_pending_cleared = true; }

    fn default_tx_power_dbm(&self) -> i8 { Self::DEFAULT_TX_POWER_DBM }

    fn energy_detect(&mut self, duration_us: u32) -> impl Future<Output = Result<u8, PhyError>> {
        self.energy_windows.push(duration_us).unwrap_or_else(drop);
        future::ready(self.energy)
    }

    fn poll_response_wait_us(&self) -> u32 { self.poll_wait_us.unwrap_or(Self::POLL_RESPONSE_WAIT_US) }

    fn receive(&mut self, timeout_us: u32, frame: &mut PhyRxFrame) -> impl Future<Output = Result<bool, PhyError>> {
        self.rx_timeouts.push(timeout_us).unwrap_or_else(drop);
        future::ready(
            self.rx_frames
                .pop_front()
                .unwrap_or(Ok(None))
                .map(|received| received.map(|heard| *frame = heard).is_some()),
        )
    }

    fn send_ack(&mut self, sequence: u8, frame_pending: bool) -> impl Future<Output = Result<(), PhyError>> {
        future::ready(
            self.ack_result.and_then(|()| self.sent_acks.push((sequence, frame_pending)).or(Err(PhyError::Hardware))),
        )
    }

    fn set_ack_frame_pending(&mut self, source: &MacAddress, pending: bool) -> Result<(), PhyError> {
        self.hw_pending.push((*source, pending)).or(Err(PhyError::Hardware))
    }

    fn set_address_filter(&mut self, filter: Option<PhyAddressFilter>) -> Result<(), PhyError> {
        self.filter = filter;
        Ok(())
    }

    fn set_channel(&mut self, channel: u8) -> Result<(), PhyError> {
        if self.fail_channel == Some(channel) {
            return Err(PhyError::Hardware);
        }
        self.channel = channel;
        Ok(())
    }

    fn set_rx_on_when_idle(&mut self, enabled: bool) { self.rx_on_when_idle = Some(enabled); }

    fn set_tx_power(&mut self, dbm: i8) -> Result<(), PhyError> {
        self.tx_power = dbm;
        Ok(())
    }

    fn sleep(&mut self) -> Result<(), PhyError> { Ok(()) }

    fn transmit_offloaded(
        &mut self,
        frame: &[u8],
        ack_requested: bool,
        params: TxParams,
    ) -> impl Future<Output = Result<Option<AckResult>, PhyError>> {
        assert_eq!(TypeId::of::<T>(), TypeId::of::<FullTx>(), "Full offload hook used by a non-Full PHY");
        future::ready(self.record_tx(frame).and_then(|()| {
            self.offload_calls.push((ack_requested, params)).or(Err(PhyError::Hardware))?;
            self.offload_results.pop_front().unwrap_or(Ok(None))
        }))
    }

    fn transmit_without_cca(&mut self, frame: &[u8]) -> impl Future<Output = Result<Option<AckResult>, PhyError>> {
        self.forced_tx = self.forced_tx.saturating_add(1);
        future::ready(
            self.record_tx(frame).and_then(|()| {
                if T::ACK_WAIT { self.offload_results.pop_front().unwrap_or(Ok(None)) } else { Ok(None) }
            }),
        )
    }

    fn try_transmit(&mut self, frame: &[u8]) -> impl Future<Output = Result<(), PhyError>> {
        self.tx_attempts = self.tx_attempts.saturating_add(1);
        self.now_us = self.now_us.wrapping_add(self.tx_duration_us);
        future::ready(self.record_tx(frame).and_then(|()| self.tx_results.pop_front().unwrap_or(Ok(()))))
    }

    async fn try_transmit_acknowledged(&mut self, frame: &[u8]) -> Result<Option<AckResult>, PhyError> {
        assert!(T::ACK_WAIT, "AckWait hook used by a non-AckWait PHY");
        self.try_transmit(frame).await?;
        self.offload_results.pop_front().unwrap_or(Ok(None))
    }

    fn wake(&mut self) -> Result<(), PhyError> { Ok(()) }
}

impl<T: TxOffload, const FALLBACK: bool, const POWER: i8, const REPORT: u8> ForwardAesProvider
    for TestPhy<T, FALLBACK, POWER, REPORT>
{
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ { SoftwareAes128::new(key) }
}

impl<T: TxOffload + 'static, const FALLBACK: bool, const POWER: i8, const REPORT: u8> PlatformServices
    for TestPhy<T, FALLBACK, POWER, REPORT>
{
    fn delay_micros(&mut self, duration_us: u32) -> impl Future<Output = ()> {
        self.delayed_us = self.delayed_us.saturating_add(duration_us);
        self.delays = self.delays.saturating_add(1);
        future::ready(())
    }

    fn fill_random(&mut self, output: &mut [u8]) -> Result<(), MacError> {
        output.fill(3);
        Ok(())
    }

    fn monotonic_micros(&self) -> u32 { self.now_us }
}

/// Poll `future` to completion on the current thread.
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

/// An end-device core on a software-transmit `TestPhy`.
fn core() -> Option<Core<TestPhy>> { core_of() }

/// An end-device core on a `TestPhy` with the offload `T`.
fn core_of<T, const FALLBACK: bool>() -> Option<Core<TestPhy<T, FALLBACK>>>
where
    T: TxOffload + 'static,
{
    Core::new(TestPhy::new(), MacPib::new(IEEE, 1, 2)).ok()
}

#[test]
fn rx_on_when_idle_follows_the_pib_and_full_reconfiguration() {
    let mut core = assert_some!(core());
    assert_eq!(core.phy().rx_on_when_idle, Some(false));

    assert_ok!(core.set_pib(pib::Attribute::MacRxOnWhenIdle, pib::Value::Bool(true)));
    assert_eq!(core.phy().rx_on_when_idle, Some(true));

    core.phy_mut().rx_on_when_idle = None;
    assert_ok!(core.wake());
    assert_eq!(core.phy().rx_on_when_idle, Some(true));

    assert_ok!(core.set_pib(pib::Attribute::MacRxOnWhenIdle, pib::Value::Bool(false)));
    assert_eq!(core.phy().rx_on_when_idle, Some(false));
}

fn association_response(sequence: u8, assigned_address: ShortAddress, status: u8) -> Option<heapless::Vec<u8, 24>> {
    let mut frame = heapless::Vec::new();
    frame.extend_from_slice(&0x8C63_u16.to_le_bytes()).ok()?;
    frame.push(sequence).ok()?;
    frame.extend_from_slice(&0x1234_u16.to_le_bytes()).ok()?;
    frame.extend_from_slice(&IEEE).ok()?;
    frame.extend_from_slice(&0x0000_u16.to_le_bytes()).ok()?;
    frame.push(0x02).ok()?;
    frame.extend_from_slice(&assigned_address.get().to_le_bytes()).ok()?;
    frame.push(status).ok()?;
    Some(frame)
}

fn associate_request() -> MlmeAssociateRequest {
    MlmeAssociateRequest {
        channel:         15,
        coord_address:   MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x0000)),
        capability_info: CapabilityInfo::new().with_allocate_address(true),
    }
}

fn associated_core() -> Option<Core<TestPhy>> { associated_core_of() }

fn associated_core_of<T, const FALLBACK: bool>() -> Option<Core<TestPhy<T, FALLBACK>>>
where
    T: TxOffload + 'static,
{
    let mut core = core_of()?;
    core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))).ok()?;
    core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))).ok()?;
    core.set_pib(pib::Attribute::MacCoordShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x0000))).ok()?;
    core.set_pib(pib::Attribute::MacAssociatedPanCoord, pib::Value::Bool(true)).ok()?;
    Some(core)
}

#[test]
fn default_reset_restores_the_phy_default_tx_power() {
    let mut core: Core<TestPhy> = assert_ok!(Core::new(TestPhy::new(), MacPib::new(IEEE, 1, 2)));
    assert_ok!(core.reset(true));
    // The IEEE default unless the PHY overrides it.
    assert_eq!(core.get_pib(pib::Attribute::PhyTransmitPower), pib::Value::I8(0));
    assert_eq!(core.phy().tx_power, 0);

    let mut powered: Core<TestPhy<SoftwareTx, false, 3>> =
        assert_ok!(Core::new(TestPhy::new(), MacPib::new(IEEE, 1, 2)));
    assert_ok!(powered.set_pib(pib::Attribute::PhyTransmitPower, pib::Value::I8(-4)));
    assert_eq!(powered.phy().tx_power, -4);
    assert_ok!(powered.reset(true));
    assert_eq!(powered.get_pib(pib::Attribute::PhyTransmitPower), pib::Value::I8(3));
    assert_eq!(powered.phy().tx_power, 3);
}

#[test]
fn constructor_applies_pib_to_phy() {
    let core = assert_some!(core());
    assert_eq!(core.phy().channel, 11);
    assert_eq!(core.phy().tx_power, 0);
    assert_eq!(
        core.phy().filter,
        Some(PhyAddressFilter {
            pan_id:           PanId::new(0xFFFF),
            short_address:    ShortAddress::new(0xFFFF),
            extended_address: IEEE,
        })
    );
}

#[test]
fn failed_phy_update_does_not_commit_pib_state() {
    let mut core = assert_some!(core());
    core.phy_mut().fail_channel = Some(26);

    assert_eq!(core.set_pib(pib::Attribute::PhyCurrentChannel, pib::Value::U8(26)), Err(MacError::RadioError));
    assert_eq!(core.get_pib(pib::Attribute::PhyCurrentChannel), pib::Value::U8(11));
}

#[test]
fn destination_filter_accepts_exact_and_broadcast_addresses() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));

    let exact = MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678));
    let broadcast = MacAddress::Short(PanId::new(0xFFFF), ShortAddress::new(0xFFFF));
    let other = MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x9ABC));

    assert!(core.accepts_destination(&exact));
    assert!(core.is_exact_destination(&exact));
    assert!(core.accepts_destination(&broadcast));
    assert!(!core.is_exact_destination(&broadcast));
    assert!(!core.accepts_destination(&other));
}

#[test]
fn unassociated_address_is_not_an_exact_broadcast_match() {
    let core = assert_some!(core());
    let broadcast = MacAddress::Short(PanId::new(0xFFFF), ShortAddress::new(0xFFFF));

    assert!(core.accepts_destination(&broadcast));
    assert!(!core.is_exact_destination(&broadcast));
}

#[test]
fn promiscuous_mode_disables_hardware_and_software_filtering() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPromiscuousMode, pib::Value::Bool(true)));

    assert_eq!(core.phy().filter, None);
    assert!(core.accepts_destination(&MacAddress::Short(PanId::new(0x1111), ShortAddress::new(0x2222))));
}

#[test]
fn platform_services_delegate_to_phy() {
    let mut core = assert_some!(core());
    let mut random = [0; 4];
    assert_ok!(core.fill_random(&mut random));

    assert_eq!(core.monotonic_micros(), 123);
    assert_eq!(random, [3; 4]);
}

#[test]
fn csma_retries_busy_channel_with_pib_backoff_policy() {
    let mut core = assert_some!(core());
    assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    assert_ok!(core.phy_mut().tx_results.push_back(Ok(())));

    assert_ok!(block_on(core.transmit_csma(&[1, 2, 3])));

    assert_eq!(core.phy().tx_attempts, 3);
    assert!(core.phy().delayed_us >= UNIT_BACKOFF_PERIOD_US);
}

#[test]
fn acknowledged_transmit_retries_until_matching_ack() {
    let mut core = assert_some!(core());
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(None)));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x12, 0x00, 0x2A], 255)))))
    );

    let result = assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])));

    assert_eq!(result, AckResult { frame_pending: true });
    assert_eq!(core.phy().tx_attempts, 2);
}

#[test]
fn ack_wait_preserves_non_ack_frames() {
    let mut core = assert_some!(core());
    let data = assert_ok!(PhyRxFrame::from_slice(&[0x41, 0x88, 0x10, 0xAA], 100));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(data))));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x2A], 255)))))
    );

    assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])));

    assert_eq!(core.take_pending_rx(), Some(data));
}

#[test]
fn acknowledged_transmit_stops_after_configured_retries() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacMaxFrameRetries, pib::Value::U8(2)));

    assert_eq!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])), Err(MacError::NoAck));
    assert_eq!(core.phy().tx_attempts, 3);
}

#[test]
fn active_scan_collects_beacon_and_restores_radio_config() {
    let mut core = assert_some!(core());
    let beacon = [
        0x00, 0x80, 0x55, 0x3C, 0x5A, 0x4B, 0x3C, 0xFF, 0xCF, 0x00, 0x00, 0x00, 0x22, 0x84, 1, 2, 3, 4, 5, 6, 7, 8, 0,
        0, 0, 0x09,
    ];
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&beacon, 200))))));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(None)));

    let confirm = assert_ok!(block_on(core.scan(&MlmeScanRequest {
        scan_type:     ScanType::Active,
        channel_mask:  ChannelMask::new(1 << 15),
        scan_duration: 3,
    })));

    assert_eq!(confirm.pan_descriptors.len(), 1);
    assert_eq!(confirm.pan_descriptors.first().map(|descriptor| descriptor.channel), Some(15));
    assert_eq!(core.phy().channel, 11);
    assert!(core.phy().filter.is_some());
    assert_eq!(core.phy().last_tx.get(..3), Some(&[0x03, 0x08, 1][..]));
}

#[test]
fn ed_scan_uses_phy_measurement_and_restores_channel() {
    let mut core = assert_some!(core());
    core.phy_mut().energy = Ok(177);

    let confirm = assert_ok!(block_on(core.scan(&MlmeScanRequest {
        scan_type:     ScanType::Ed,
        channel_mask:  ChannelMask::new(1 << 20),
        scan_duration: 2,
    })));

    assert_eq!(confirm.energy_list.len(), 1);
    assert_eq!(confirm.energy_list.first().map(|measured| (measured.channel, measured.energy)), Some((20, 177)));
    assert_eq!(core.phy().channel, 11);
}

/// IEEE 802.15.4 scans each channel for aBaseSuperframeDuration ×
/// (2^n + 1) symbols: 138 240 µs for `ScanDuration` 3, where 2n + 1
/// superframes would be 107 520 µs, and 251.7 s for the largest, 14.
#[test]
fn ed_scan_measures_each_channel_for_two_to_the_n_plus_one_superframes() {
    let mut core = assert_some!(core());
    for (duration, window_us) in [(0, 30_720), (3, 138_240), (14, 251_673_600)] {
        core.phy_mut().energy_windows.clear();
        assert_ok!(block_on(core.scan(&MlmeScanRequest {
            scan_type:     ScanType::Ed,
            channel_mask:  ChannelMask::new((1 << 11) | (1 << 26)),
            scan_duration: duration,
        })));
        assert_eq!(core.phy().energy_windows.as_slice(), &[window_us, window_us]);
    }
}

#[test]
fn scan_rejects_invalid_duration_without_changing_filter() {
    let mut core = assert_some!(core());
    let filter = core.phy().filter;

    assert!(matches!(
        block_on(core.scan(&MlmeScanRequest {
            scan_type:     ScanType::Active,
            channel_mask:  ChannelMask::new(1 << 15),
            scan_duration: 15,
        })),
        Err(MacError::InvalidParameter)
    ));
    assert_eq!(core.phy().filter, filter);
    assert_eq!(core.phy().channel, 11);
}

#[test]
fn transmit_data_uses_shared_frame_builder_and_ack_engine() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );

    let confirm = assert_ok!(block_on(core.transmit_data(&McpsDataRequest {
        src_addr_mode: AddressMode::Short,
        dst_address:   MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x0000)),
        payload:       &[0xAA, 0xBB],
        msdu_handle:   7,
        tx_options:    TxOptions::new().with_ack_tx(true),
    })));

    assert_eq!(confirm.msdu_handle, 7);
    assert_eq!(core.phy().last_tx.as_slice(), [0x61, 0x88, 0x01, 0x34, 0x12, 0x00, 0x00, 0x78, 0x56, 0xAA, 0xBB]);
}

#[test]
fn receive_data_sends_software_ack_for_exact_unicast() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));
    let incoming = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xCC],
        sequence:      0x2A,
        src_addr_mode: AddressMode::Short,
    }));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&incoming, 180))))));

    let indication = assert_ok!(block_on(core.receive_data(5_000)));

    assert_eq!(indication.payload.as_slice(), [0xCC]);
    assert_eq!(indication.lqi, 180);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x2A, false)]);
}

/// `rx-rssi`: the PHY's RSSI reaches the data indication; a frame whose
/// PHY does not measure it reports `RSSI_UNKNOWN_DBM`.
#[test]
#[cfg(feature = "rx-rssi")]
fn received_frame_rssi_reaches_the_indication() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    let gpdf = [
        0x01, 0x08, 0xA7, 0xFF, 0xFF, 0xFF, 0xFF, // MAC header, seq 0xA7
        0x8C, 0x10, 0x32, 0x54, 0x76, 0x98, 0x20, // NWK FC v3, SrcID, Off
    ];
    let unmeasured = assert_ok!(PhyRxFrame::from_slice(&gpdf, 150));
    assert_eq!(unmeasured.rssi_dbm(), RSSI_UNKNOWN_DBM);
    let mut measured = unmeasured;
    measured.set_rssi_dbm(-57);
    let rx = &mut core.phy_mut().rx_frames;
    assert_ok!(rx.push_back(Ok(Some(measured))));
    assert_ok!(rx.push_back(Ok(Some(unmeasured))));

    let first = assert_ok!(block_on(core.receive_data(5_000)));
    assert_eq!(first.payload.rssi_dbm(), -57);
    let second = assert_ok!(block_on(core.receive_data(5_000)));
    assert_eq!(second.payload.rssi_dbm(), -128);
    assert_eq!(MacFrame::new().rssi_dbm(), -128);
}

/// A Green Power data frame (GP 1.1 A.1.4.1: MAC FC 0x0801 — data,
/// broadcast PAN/short destination, no source address) is delivered to
/// the stack with its MAC sequence number, which unsecured GPDFs use as
/// their duplicate/replay counter.
#[test]
#[cfg(feature = "green-power")]
fn gpdf_broadcast_is_delivered_with_its_mac_sequence() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    let gpdf = [
        0x01, 0x08, 0xA7, 0xFF, 0xFF, 0xFF, 0xFF, // MAC header, seq 0xA7
        0x8C, 0x10, 0x32, 0x54, 0x76, 0x98, 0x20, // NWK FC v3, SrcID, Off
    ];
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&gpdf, 150))))));

    let indication = assert_ok!(block_on(core.receive_data(5_000)));

    assert_eq!(indication.payload.as_slice(), &gpdf[7..]);
    assert_eq!(indication.payload.mac_sequence(), 0xA7);
    assert!(matches!(indication.src_address, MacAddress::Short(_, ShortAddress::BROADCAST)));
}

#[test]
fn transmit_data_clears_ack_request_for_broadcast() {
    let mut core = assert_some!(core());

    assert_ok!(block_on(core.transmit_data(&McpsDataRequest {
        src_addr_mode: AddressMode::Extended,
        dst_address:   MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0xFFFF)),
        payload:       &[0xAA],
        msdu_handle:   8,
        tx_options:    TxOptions::new().with_ack_tx(true),
    })));

    assert_eq!(core.phy().tx_attempts, 1);
    assert_eq!(core.phy().last_tx.first().map(|control| control & (1 << 5_u8)), Some(0));
}

#[test]
fn receive_data_never_acks_broadcast() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    let incoming = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0xFFFF)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xDD],
        sequence:      0x2B,
        src_addr_mode: AddressMode::Short,
    }));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&incoming, 170))))));

    let indication = assert_ok!(block_on(core.receive_data(5_000)));

    assert_eq!(indication.payload.as_slice(), [0xDD]);
    assert!(core.phy().sent_acks.is_empty());
}

#[test]
fn hardware_auto_ack_suppresses_software_ack() {
    let mut core = assert_some!(core());
    core.phy_mut().capabilities.hardware_auto_ack = true;
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));
    let incoming = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xEE],
        sequence:      0x2C,
        src_addr_mode: AddressMode::Short,
    }));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&incoming, 160))))));

    assert_ok!(block_on(core.receive_data(5_000)));

    assert!(core.phy().sent_acks.is_empty());
}

/// A router at PAN 0x1234, short 0x0001 (`parent_core`), receiving
/// `frames`.
#[cfg(feature = "rx-retransmission-filter")]
fn parent_receiving(frames: &[PhyRxFrame]) -> Option<ParentCore> {
    let mut core = parent_core()?;
    for frame in frames {
        core.phy_mut().rx_frames.push_back(Ok(Some(*frame))).ok()?;
    }
    Some(core)
}

#[cfg(feature = "rx-retransmission-filter")]
#[test]
fn a_repeated_acknowledged_data_frame_is_acknowledged_again_but_indicated_once() {
    let mut core = assert_some!(parent_receiving(&[
        assert_some!(unicast_data(0x2A, 0x4321, TO_ROUTER, 0xCC)),
        assert_some!(unicast_data(0x2A, 0x4321, TO_ROUTER, 0xCC)),
        assert_some!(unicast_data(0x2B, 0x4321, TO_ROUTER, 0xDD)),
    ]));

    let first = assert_ok!(block_on(core.receive_data(5_000)));
    let second = assert_ok!(block_on(core.receive_data(5_000)));

    assert_eq!(first.payload.as_slice(), [0xCC]);
    assert_eq!(second.payload.as_slice(), [0xDD]);
    // The sender missed the first ACK: the repeat is acknowledged too.
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x2A, false), (0x2A, false), (0x2B, false)]);
    assert_eq!(core.rx_retransmissions_rejected(), Some(1));
    assert_eq!(MacDriver::rx_retransmissions_rejected(&core), Some(1));
    assert_eq!(block_on(core.receive_data(5_000)).map(|_| ()), Err(MacError::NoData));
}

#[cfg(feature = "rx-retransmission-filter")]
#[test]
fn the_same_dsn_from_another_sender_or_after_the_window_is_a_new_frame() {
    let mut core = assert_some!(parent_receiving(&[
        assert_some!(unicast_data(0x2A, 0x0011, TO_ROUTER, 0x01)),
        assert_some!(unicast_data(0x2A, 0x0012, TO_ROUTER, 0x02))
    ]));
    assert_eq!(assert_ok!(block_on(core.receive_data(5_000))).payload.as_slice(), [0x01]);
    assert_eq!(assert_ok!(block_on(core.receive_data(5_000))).payload.as_slice(), [0x02]);

    core.phy_mut().now_us += RX_RETRANSMISSION_WINDOW_US;
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_some!(unicast_data(0x2A, 0x0011, TO_ROUTER, 0x03))))));
    assert_eq!(assert_ok!(block_on(core.receive_data(5_000))).payload.as_slice(), [0x03]);
    assert_eq!(core.rx_retransmissions_rejected(), Some(0));
}

#[cfg(feature = "rx-retransmission-filter")]
#[test]
fn frames_without_an_ack_request_are_never_retransmissions() {
    let bytes = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   false,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(TO_ROUTER)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0011),
        payload:       &[0xEE],
        sequence:      0x2A,
        src_addr_mode: AddressMode::Short,
    }));
    let frame = assert_ok!(PhyRxFrame::from_slice(&bytes, 200));
    let mut core = assert_some!(parent_receiving(&[frame, frame]));

    assert_ok!(block_on(core.receive_data(5_000)));
    assert_ok!(block_on(core.receive_data(5_000)));

    assert_eq!(core.rx_retransmissions_rejected(), Some(0));
}

#[cfg(feature = "rx-retransmission-filter")]
#[test]
fn a_sender_evicted_from_the_retransmission_table_is_indicated_again() {
    let mut core = assert_some!(parent_receiving(&[]));
    let newest = 0x0010 + assert_ok!(u16::try_from(RX_RETRANSMISSION_SOURCES)) + 1;
    let mut payloads = heapless::Vec::<u8, 8>::new();
    // Senders 0x11..=0x15: 0x15 takes 0x11's slot (round robin). Then
    // 0x11 repeats its frame (taken as new) and 0x15 repeats its frame
    // (rejected).
    let senders = (0x0011..=newest).chain([0x0011, newest]);
    for (index, sender) in senders.enumerate() {
        assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_some!(unicast_data(
            0x10,
            sender,
            TO_ROUTER,
            assert_ok!(u8::try_from(index))
        ))))));
        if let Ok(indication) = block_on(core.receive_data(5_000)) {
            assert_ok!(payloads.push(assert_some!(indication.payload.as_slice().first().copied())));
        }
        core.phy_mut().now_us += 1_000;
    }

    assert_eq!(payloads.as_slice(), [0, 1, 2, 3, 4, 5]);
    assert_eq!(core.rx_retransmissions_rejected(), Some(1));
}

#[cfg(feature = "rx-retransmission-filter")]
#[test]
fn a_mac_reset_forgets_the_senders_but_keeps_the_count() {
    let mut core = assert_some!(parent_receiving(&[
        assert_some!(unicast_data(0x2A, 0x0011, TO_ROUTER, 0x01)),
        assert_some!(unicast_data(0x2A, 0x0011, TO_ROUTER, 0x01))
    ]));
    assert_ok!(block_on(core.receive_data(5_000)));
    assert_eq!(block_on(core.receive_data(5_000)).map(|_| ()), Err(MacError::NoData));
    assert_eq!(core.rx_retransmissions_rejected(), Some(1));

    assert_ok!(core.reset_pib(0, 0));

    assert_eq!(core.rx_retransmissions_rejected(), Some(1));
    assert!(core.role.retransmissions().heard.iter().all(|heard| heard.source == 0));
}

#[cfg(not(feature = "rx-retransmission-filter"))]
#[test]
fn without_the_filter_a_parent_leaves_repeats_to_the_nwk_layer() {
    let mut core = assert_some!(parent_core());
    for _ in 0..2_u8 {
        assert_ok!(
            core.phy_mut().rx_frames.push_back(Ok(Some(assert_some!(unicast_data(0x2A, 0x4321, 0x0001, 0xCC)))))
        );
    }

    assert_ok!(block_on(core.receive_data(5_000)));
    assert_ok!(block_on(core.receive_data(5_000)));

    assert_eq!(core.phy().sent_acks.as_slice(), [(0x2A, false), (0x2A, false)]);
    assert_eq!(core.rx_retransmissions_rejected(), None);
}

#[test]
fn an_end_device_leaves_repeats_to_the_nwk_layer() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));
    for _ in 0..2_u8 {
        assert_ok!(
            core.phy_mut().rx_frames.push_back(Ok(Some(assert_some!(unicast_data(0x2A, 0x0000, 0x5678, 0xCC)))))
        );
    }

    assert_ok!(block_on(core.receive_data(5_000)));
    assert_ok!(block_on(core.receive_data(5_000)));

    assert_eq!(core.rx_retransmissions_rejected(), None);
    assert_eq!(MacDriver::rx_retransmissions_rejected(&core), None);
}

#[test]
fn association_accepts_a_direct_response_and_commits_pib_state() {
    let mut core = assert_some!(core());
    let response = assert_some!(association_response(0x44, ShortAddress::new(0x5678), 0));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&response, 210))))));

    let confirm = assert_ok!(block_on(core.associate(&associate_request())));

    assert_eq!(confirm.status, AssociationStatus::Success);
    assert_eq!(confirm.short_address, ShortAddress::new(0x5678));
    assert_eq!(core.get_pib(pib::Attribute::MacShortAddress), pib::Value::ShortAddress(ShortAddress::new(0x5678)));
    assert_eq!(core.get_pib(pib::Attribute::MacCoordShortAddress), pib::Value::ShortAddress(ShortAddress::new(0x0000)));
    assert_eq!(core.get_pib(pib::Attribute::MacAssociatedPanCoord), pib::Value::Bool(true));
    assert_eq!(core.phy().channel, 15);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x44, false)]);
}

#[test]
fn association_uses_a_response_retained_during_the_ack_window() {
    let mut core = assert_some!(core());
    let response = assert_some!(association_response(0x44, ShortAddress::new(0x5678), 0));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&response, 210))))));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );

    let confirm = assert_ok!(block_on(core.associate(&associate_request())));

    assert_eq!(confirm.status, AssociationStatus::Success);
    assert_eq!(confirm.short_address, ShortAddress::new(0x5678));
    assert_eq!(core.phy().tx_attempts, 1);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x44, false)]);
}

#[test]
fn retained_association_response_is_taken_without_reordering() {
    let mut core = assert_some!(core());
    assert_ok!(core.prepare_association(&associate_request()));
    let data = |tag: u8| PhyRxFrame::from_slice(&[0x41, 0x88, tag], 200).ok();
    let response = assert_some!(association_response(0x44, ShortAddress::new(0x5678), 0));
    core.pending_rx.push_back(assert_some!(data(1)));
    core.pending_rx.push_back(assert_ok!(PhyRxFrame::from_slice(&response, 210)));
    core.pending_rx.push_back(assert_some!(data(2)));
    core.pending_rx.push_back(assert_some!(data(3)));

    assert_eq!(core.take_pending_association_response(), Some((ShortAddress::new(0x5678), 0)));
    assert_eq!(core.take_pending_association_response(), None);
    let mut order = heapless::Vec::<u8, 4>::new();
    while let Some(frame) = core.pending_rx.pop_front() {
        assert_ok!(order.push(assert_some!(frame.as_slice().get(2).copied())));
    }
    assert_eq!(order.as_slice(), [1, 2, 3]);
}

#[test]
fn association_polls_for_an_indirect_response() {
    let mut core = assert_some!(core());
    let response = assert_some!(association_response(0x44, ShortAddress::new(0x5678), 0));
    for frame in [
        Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255))),
        None,
        Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x02], 255))),
        Some(assert_ok!(PhyRxFrame::from_slice(&response, 210))),
    ] {
        assert_ok!(core.phy_mut().rx_frames.push_back(Ok(frame)));
    }

    let confirm = assert_ok!(block_on(core.associate(&associate_request())));

    assert_eq!(confirm.status, AssociationStatus::Success);
    assert_eq!(confirm.short_address, ShortAddress::new(0x5678));
    assert_eq!(core.phy().tx_attempts, 2);
}

#[test]
fn association_poll_keeps_the_backend_window_when_data_polls_are_shortened() {
    let mut core = assert_some!(core());
    core.phy_mut().poll_wait_us = Some(1_000);
    let response = assert_some!(association_response(0x44, ShortAddress::new(0x5678), 0));
    for frame in [
        Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255))),
        None,
        // Poll ACK with Frame Pending.
        Some(assert_ok!(PhyRxFrame::from_slice(&[0x12, 0x00, 0x02], 255))),
        Some(assert_ok!(PhyRxFrame::from_slice(&response, 210))),
    ] {
        assert_ok!(core.phy_mut().rx_frames.push_back(Ok(frame)));
    }

    let confirm = assert_ok!(block_on(core.associate(&associate_request())));

    assert_eq!(confirm.status, AssociationStatus::Success);
    let timeouts = &core.phy().rx_timeouts;
    assert!(timeouts.contains(&<TestPhy as RadioPhy>::POLL_RESPONSE_WAIT_US));
    assert!(!timeouts.contains(&1_000));
}

#[test]
fn association_captures_and_acks_post_response_data() {
    let mut core = assert_some!(core());
    let response = assert_some!(association_response(0x44, ShortAddress::new(0x5678), 0));
    let transport_key = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xA5, 0x5A],
        sequence:      0x55,
        src_addr_mode: AddressMode::Short,
    }));
    for frame in [
        Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255))),
        Some(assert_ok!(PhyRxFrame::from_slice(&response, 210))),
        Some(assert_ok!(PhyRxFrame::from_slice(&transport_key, 200))),
        None,
    ] {
        assert_ok!(core.phy_mut().rx_frames.push_back(Ok(frame)));
    }

    assert_ok!(block_on(core.associate(&associate_request())));
    let tx_attempts = core.phy().tx_attempts;
    let captured = assert_some!(assert_ok!(block_on(core.poll())));

    assert_eq!(captured.as_slice(), [0xA5, 0x5A]);
    assert_eq!(core.phy().tx_attempts, tx_attempts);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x44, false), (0x55, false)]);
}

#[test]
fn post_association_window_keeps_the_transport_key_ahead_of_a_broadcast_burst() {
    let mut core = assert_some!(core());
    let response = assert_some!(association_response(0x44, ShortAddress::new(0x5678), 0));
    let data = |sequence: u8, destination: u16, payload: u8, ack: bool| {
        build_data_frame(&DataFrame {
            ack_request: ack,
            dst_address: &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(destination)),
            frame_pending: false,
            own_extended: &[0; 8],
            own_short: ShortAddress::new(0x0000),
            payload: &[payload],
            sequence,
            src_addr_mode: AddressMode::Short,
        })
        .ok()
    };
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&response, 210))))));
    // The key, then more broadcasts than retained RX can hold.
    let key = assert_some!(data(0x55, 0x5678, 0xEE, true));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&key, 200))))));
    for tag in 0..=assert_ok!(u8::try_from(DEFAULT_PENDING_RX)) {
        let broadcast = assert_some!(data(0x60 + tag, 0xFFFF, tag, false));
        assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&broadcast, 200))))));
    }

    assert_ok!(block_on(core.associate(&associate_request())));
    let first = assert_ok!(block_on(core.receive_data(0)));

    assert_eq!(first.payload.as_slice(), [0xEE]);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x44, false), (0x55, false)]);
    // The burst was left with the radio for the next receive.
    assert_eq!(core.phy().rx_frames.len(), DEFAULT_PENDING_RX + 1);
}

#[test]
fn post_association_capture_error_is_reported_by_the_next_poll() {
    let mut core = assert_some!(core());
    let response = assert_some!(association_response(0x44, ShortAddress::new(0x5678), 0));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&response, 210))))));
    assert_ok!(core.phy_mut().rx_frames.push_back(Err(PhyError::Hardware)));

    let confirm = assert_ok!(block_on(core.associate(&associate_request())));
    let tx_attempts = core.phy().tx_attempts;

    assert_eq!(confirm.status, AssociationStatus::Success);
    assert!(matches!(block_on(core.poll()), Err(MacError::RadioError)));
    assert_eq!(core.phy().tx_attempts, tx_attempts);
}

#[test]
fn association_denial_does_not_assign_a_short_address() {
    let mut core = assert_some!(core());
    let response = assert_some!(association_response(0x44, ShortAddress::new(0xFFFE), 1));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&response, 210))))));

    let confirm = assert_ok!(block_on(core.associate(&associate_request())));

    assert_eq!(confirm.status, AssociationStatus::PanAtCapacity);
    assert_eq!(core.get_pib(pib::Attribute::MacShortAddress), pib::Value::ShortAddress(ShortAddress::new(0xFFFF)));
    assert_eq!(core.get_pib(pib::Attribute::MacAssociatedPanCoord), pib::Value::Bool(false));
}

#[test]
fn association_rejects_a_broadcast_coordinator() {
    let mut core = assert_some!(core());
    let mut request = associate_request();
    request.coord_address = MacAddress::Short(PanId::new(0x1234), ShortAddress::BROADCAST);

    assert!(matches!(block_on(core.associate(&request)), Err(MacError::InvalidParameter)));
    assert_eq!(core.phy().tx_attempts, 0);
    assert_eq!(core.phy().channel, 11);
}

#[test]
fn disassociation_notifies_the_parent_before_clearing_state() {
    let mut core = assert_some!(associated_core());
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );

    assert_ok!(block_on(core.disassociate(&MlmeDisassociateRequest {
        device_address: MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x0000)),
        reason:         DisassociateReason::DeviceLeave,
        tx_indirect:    false,
    })));

    assert_eq!(core.phy().tx_attempts, 1);
    assert_eq!(core.phy().last_tx.last(), Some(&0x02));
    assert_eq!(core.get_pib(pib::Attribute::MacShortAddress), pib::Value::ShortAddress(ShortAddress::new(0xFFFF)));
    assert_eq!(core.get_pib(pib::Attribute::MacPanId), pib::Value::PanId(PanId::new(0xFFFF)));
    assert_eq!(core.get_pib(pib::Attribute::MacAssociatedPanCoord), pib::Value::Bool(false));
    assert_eq!(core.phy().channel, 11);
}

#[test]
fn indirect_disassociation_is_rejected_without_changing_state() {
    let mut core = assert_some!(associated_core());

    assert!(matches!(
        block_on(core.disassociate(&MlmeDisassociateRequest {
            device_address: MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x0000)),
            reason:         DisassociateReason::DeviceLeave,
            tx_indirect:    true,
        })),
        Err(MacError::Unsupported)
    ));
    assert_eq!(core.phy().tx_attempts, 0);
    assert_eq!(core.get_pib(pib::Attribute::MacShortAddress), pib::Value::ShortAddress(ShortAddress::new(0x5678)));
}

#[test]
fn failed_disassociation_notification_still_clears_local_state() {
    let mut core = assert_some!(associated_core());

    assert!(matches!(
        block_on(core.disassociate(&MlmeDisassociateRequest {
            device_address: MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x0000)),
            reason:         DisassociateReason::DeviceLeave,
            tx_indirect:    false,
        })),
        Err(MacError::NoAck)
    ));
    assert_eq!(core.get_pib(pib::Attribute::MacShortAddress), pib::Value::ShortAddress(ShortAddress::new(0xFFFF)));
    assert_eq!(core.get_pib(pib::Attribute::MacPanId), pib::Value::PanId(PanId::new(0xFFFF)));
    assert_eq!(core.get_pib(pib::Attribute::MacAssociatedPanCoord), pib::Value::Bool(false));
}

#[test]
fn default_reset_preserves_eui_and_restores_portable_pib_defaults() {
    let mut core = assert_some!(associated_core());
    assert_ok!(core.set_pib(pib::Attribute::PhyCurrentChannel, pib::Value::U8(20)));

    assert_ok!(core.reset(true));

    assert_eq!(core.get_pib(pib::Attribute::MacExtendedAddress), pib::Value::ExtendedAddress(IEEE));
    assert_eq!(core.get_pib(pib::Attribute::MacShortAddress), pib::Value::ShortAddress(ShortAddress::new(0xFFFF)));
    assert_eq!(core.get_pib(pib::Attribute::MacPanId), pib::Value::PanId(PanId::new(0xFFFF)));
    assert_eq!(core.get_pib(pib::Attribute::PhyCurrentChannel), pib::Value::U8(11));
    assert_eq!(core.phy().channel, 11);
}

#[test]
fn non_default_reset_preserves_pib_and_clears_transient_receive_state() {
    let mut core = assert_some!(associated_core());
    core.pending_rx.push_back(assert_ok!(PhyRxFrame::from_slice(&[0x01, 0x00, 0x33], 100)));
    core.pending_error = Some(MacError::RadioError);

    assert_ok!(core.reset(false));

    assert_eq!(core.get_pib(pib::Attribute::MacShortAddress), pib::Value::ShortAddress(ShortAddress::new(0x5678)));
    assert!(core.pending_rx.is_empty());
    assert_eq!(core.pending_error, None);
}

/// Compiles only for a `MacDriver`.
const fn assert_mac_driver<T>()
where
    T: MacDriver,
{
}

#[test]
fn soft_mac_core_implements_the_end_device_mac_driver_surface() {
    assert_mac_driver::<Core<TestPhy>>();

    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::PhyTransmitPower, pib::Value::I8(-4)));
    let capabilities = MacDriver::capabilities(&core);

    assert!(!capabilities.coordinator);
    assert!(!capabilities.router);
    assert!(!capabilities.hardware_security);
    assert_eq!(capabilities.max_payload, 102);
    assert_eq!(capabilities.tx_power_min, TxPower::new(-8));
    assert_eq!(capabilities.tx_power_max, TxPower::new(4));
    assert_eq!(
        assert_ok!(block_on(MacDriver::mlme_get(&core, pib::Attribute::MacExtendedAddress))),
        pib::Value::ExtendedAddress(IEEE)
    );
}

#[test]
fn poll_returns_none_when_parent_ack_has_no_pending_data() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));
    assert_ok!(core.set_pib(pib::Attribute::MacCoordShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x0000))));
    assert_ok!(core.set_pib(pib::Attribute::MacExtendedAddress, pib::Value::ExtendedAddress([0; 8])));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );

    assert!(assert_ok!(block_on(core.poll())).is_none());
    assert_eq!(core.phy().tx_attempts, 1);
}

#[test]
fn poll_returns_indirect_data_when_frame_pending_is_set() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));
    assert_ok!(core.set_pib(pib::Attribute::MacCoordShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x0000))));
    let incoming = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xA1, 0xB2],
        sequence:      0x33,
        src_addr_mode: AddressMode::Short,
    }));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x12, 0x00, 0x01], 255)))))
    );
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&incoming, 190))))));

    let frame = assert_some!(assert_ok!(block_on(core.poll())));

    assert_eq!(frame.as_slice(), [0xA1, 0xB2]);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x33, false)]);
}

#[test]
fn poll_response_ignores_traffic_not_sent_by_parent_to_us() {
    let mut core = assert_some!(associated_core());
    let neighbour_broadcast = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   false,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0xFFFF)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x1111),
        payload:       &[0xBB],
        sequence:      0x40,
        src_addr_mode: AddressMode::Short,
    }));
    let neighbour_unicast = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x2222),
        payload:       &[0xCC],
        sequence:      0x41,
        src_addr_mode: AddressMode::Short,
    }));
    let parent_broadcast = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   false,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0xFFFF)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xDD],
        sequence:      0x42,
        src_addr_mode: AddressMode::Short,
    }));
    let parent_unicast = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xEE],
        sequence:      0x43,
        src_addr_mode: AddressMode::Short,
    }));
    let rx = &mut core.phy_mut().rx_frames;
    assert_ok!(rx.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x12, 0x00, 0x01], 255))))));
    for frame in [&neighbour_broadcast, &neighbour_unicast, &parent_broadcast, &parent_unicast] {
        assert_ok!(rx.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(frame, 190))))));
    }

    let frame = assert_some!(assert_ok!(block_on(core.poll())));

    assert_eq!(frame.as_slice(), [0xEE]);
    // The neighbour unicast is ACKed on receipt and the parent response
    // when returned; broadcasts are never ACKed.
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x41, false), (0x43, false)]);
    // Everything else stays available to normal reception, in order.
    for expected in [[0xBB], [0xCC], [0xDD]] {
        let indication = assert_ok!(block_on(core.receive_data(1_000)));
        assert_eq!(indication.payload.as_slice(), expected);
    }
    assert_eq!(core.phy().sent_acks.len(), 2);
}

#[test]
fn poll_consumes_data_queued_during_the_ack_window() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));
    assert_ok!(core.set_pib(pib::Attribute::MacCoordShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x0000))));
    let incoming = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   false,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xC3],
        sequence:      0x33,
        src_addr_mode: AddressMode::Short,
    }));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&incoming, 190))))));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );

    let frame = assert_some!(assert_ok!(block_on(core.poll())));

    assert_eq!(frame.as_slice(), [0xC3]);
    assert!(core.phy().sent_acks.is_empty());
}

#[test]
fn ack_window_immediately_acknowledges_queued_unicast_data() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));
    let incoming = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xD4],
        sequence:      0x34,
        src_addr_mode: AddressMode::Short,
    }));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&incoming, 190))))));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x44], 255)))))
    );

    let heard = assert_ok!(block_on(core.listen(ACK_WAIT_US, Want::Ack(0x44), None)));
    assert!(matches!(heard, Some(Heard::Ack(_))), "ACK not matched");
    let Some(Heard::Ack(ack)) = heard else { return };

    assert!(!ack.frame_pending);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x34, false)]);
    assert_eq!(assert_some!(core.take_pending_data()).as_slice(), [0xD4]);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x34, false)]);
}

#[test]
fn poll_uses_short_source_once_when_assigned() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x5678))));
    assert_ok!(core.set_pib(pib::Attribute::MacCoordShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x0000))));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );

    assert!(assert_ok!(block_on(core.poll())).is_none());
    assert_eq!(core.phy().tx_attempts, 1);
    assert_eq!(core.phy().last_tx.as_slice(), [0x63, 0x88, 0x01, 0x34, 0x12, 0x00, 0x00, 0x78, 0x56, 0x04]);
}

#[test]
fn poll_uses_extended_source_before_short_assignment() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PanId::new(0x1234))));
    assert_ok!(core.set_pib(pib::Attribute::MacCoordShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x0000))));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x01], 255)))))
    );

    assert!(assert_ok!(block_on(core.poll())).is_none());
    assert_eq!(core.phy().tx_attempts, 1);
    assert_eq!(core.phy().last_tx.get(..7), Some(&[0x63, 0xC8, 0x01, 0x34, 0x12, 0x00, 0x00][..]));
    assert_eq!(core.phy().last_tx.get(7..15), Some(&IEEE[..]));
    assert_eq!(core.phy().last_tx.get(15), Some(&0x04));
}

#[test]
fn poll_rejects_missing_coordinator_addresses() {
    let mut core = assert_some!(core());

    assert!(matches!(block_on(core.poll()), Err(MacError::InvalidParameter)));
    assert_eq!(core.phy().tx_attempts, 0);
}

#[test]
fn short_source_data_requires_an_assigned_address() {
    let mut core = assert_some!(core());

    assert!(matches!(
        block_on(core.transmit_data(&McpsDataRequest {
            src_addr_mode: AddressMode::Short,
            dst_address:   MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x0000)),
            payload:       &[0xAA],
            msdu_handle:   9,
            tx_options:    TxOptions::default(),
        })),
        Err(MacError::InvalidParameter)
    ));
    assert_eq!(core.phy().tx_attempts, 0);
}

// ── Hardware offload path selection ─────────────────────────

#[test]
fn full_offload_hands_csma_ack_and_retries_to_the_phy() {
    let mut core = assert_some!(core_of::<FullTx, false>());
    assert_ok!(core.phy_mut().offload_results.push_back(Ok(Some(AckResult { frame_pending: true }))));

    let ack = assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])));

    assert!(ack.frame_pending);
    // The software CSMA/ACK engine is not used at all.
    assert_eq!(core.phy().tx_attempts, 0);
    assert_eq!(core.phy().delayed_us, 0);
    assert_eq!(core.phy().offload_calls.as_slice(), [(true, core.tx_params())]);
}

#[test]
fn full_offload_maps_missing_ack_and_busy_channel() {
    let mut core = assert_some!(core_of::<FullTx, false>());
    assert_ok!(core.phy_mut().offload_results.push_back(Ok(None)));
    assert_ok!(core.phy_mut().offload_results.push_back(Err(PhyError::ChannelBusy)));
    assert_ok!(core.phy_mut().offload_results.push_back(Ok(None)));

    assert_eq!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])), Err(MacError::NoAck));
    assert_eq!(block_on(core.transmit_csma(&[0x41, 0x88, 0x2B])), Err(MacError::ChannelAccessFailure));
    // Without an ACK request `Ok(None)` is a successful transmission.
    assert_eq!(block_on(core.transmit_csma(&[0x41, 0x88, 0x2C])), Ok(()));
    assert_eq!(core.phy().offload_calls.len(), 3);
    assert_eq!(core.phy().offload_calls.get(2).map(|&(ack_requested, _)| ack_requested), Some(false));
    assert_eq!(core.phy().tx_attempts, 0);
}

#[test]
fn ack_wait_offload_keeps_software_backoff_and_retries() {
    let mut core = assert_some!(core_of::<AckWaitTx, false>());
    let phy = core.phy_mut();
    assert_ok!(phy.tx_results.push_back(Err(PhyError::ChannelBusy)));
    assert_ok!(phy.tx_results.push_back(Ok(())));
    assert_ok!(phy.tx_results.push_back(Ok(())));
    // First transmission: ACK window closes empty; retry is ACKed.
    assert_ok!(phy.offload_results.push_back(Ok(None)));
    assert_ok!(phy.offload_results.push_back(Ok(Some(AckResult::default()))));
    // A frame the software ACK wait would have consumed stays unread.
    assert_ok!(phy.rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x2A], 255))))));

    let ack = assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])));

    assert!(!ack.frame_pending);
    assert_eq!(core.phy().tx_attempts, 3);
    assert!(core.phy().delayed_us >= UNIT_BACKOFF_PERIOD_US);
    assert_eq!(core.phy().rx_frames.len(), 1);
    assert!(core.phy().offload_calls.is_empty());
}

#[test]
fn a_busy_channel_fails_without_forced_transmission() {
    let mut core = assert_some!(core_of::<AckWaitTx, false>());
    for _ in 0..5_u8 {
        assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    }
    assert_eq!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])), Err(MacError::ChannelAccessFailure));
    // macMaxCSMABackoffs (4) + 1 assessments, nothing forced.
    assert_eq!((core.phy().tx_attempts, core.phy().forced_tx), (5, 0));
}

#[test]
fn a_frame_goes_out_without_cca_after_the_set_failed_rounds() {
    // EmberZNet's forceTxAfterFailedCca(1), which bellows sets: one failed
    // CSMA-CA round, then the frame without CCA (after its random backoff).
    let mut core = assert_some!(core_of::<AckWaitTx, false>());
    assert_ok!(core.set_force_tx_after_failed_cca(1));
    for _ in 0..5_u8 {
        assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    }
    assert_ok!(core.phy_mut().offload_results.push_back(Ok(Some(AckResult { frame_pending: true }))));
    let delayed = core.phy().delayed_us;
    let ack = assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])));
    assert!(ack.frame_pending);
    assert_eq!((core.phy().tx_attempts, core.phy().forced_tx), (5, 1));
    assert_eq!(core.phy().last_tx.as_slice(), [0x61, 0x88, 0x2A]);
    assert!(core.phy().delayed_us > delayed, "the first round backed off");

    // Two rounds (of two assessments each, macMaxCSMABackoffs 1).
    let mut two_rounds = assert_some!(core_of::<AckWaitTx, false>());
    assert_ok!(two_rounds.set_pib(pib::Attribute::MacMaxCsmaBackoffs, pib::Value::U8(1)));
    assert_ok!(two_rounds.set_force_tx_after_failed_cca(2));
    for _ in 0..4_u8 {
        assert_ok!(two_rounds.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    }
    assert_ok!(two_rounds.phy_mut().offload_results.push_back(Ok(Some(AckResult::default()))));
    assert_ok!(block_on(two_rounds.transmit_acknowledged(&[0x61, 0x88, 0x2B])));
    assert_eq!((two_rounds.phy().tx_attempts, two_rounds.phy().forced_tx), (4, 1));

    // A clear channel never forces anything.
    let mut clear = assert_some!(core_of::<AckWaitTx, false>());
    assert_ok!(clear.set_force_tx_after_failed_cca(3));
    assert_ok!(clear.phy_mut().offload_results.push_back(Ok(Some(AckResult::default()))));
    assert_ok!(block_on(clear.transmit_acknowledged(&[0x61, 0x88, 0x2C])));
    assert_eq!((clear.phy().tx_attempts, clear.phy().forced_tx), (1, 0));
}

#[test]
fn a_forced_frame_keeps_its_retries_without_cca() {
    let mut core = assert_some!(core_of::<AckWaitTx, false>());
    assert_ok!(core.set_pib(pib::Attribute::MacMaxFrameRetries, pib::Value::U8(2)));
    assert_ok!(core.set_force_tx_after_failed_cca(1));
    for _ in 0..5_u8 {
        assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    }
    // No ACK to any of the forced transmissions: macMaxFrameRetries more,
    // all without CCA.
    assert_eq!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])), Err(MacError::NoAck));
    assert_eq!((core.phy().tx_attempts, core.phy().forced_tx), (5, 3));
    // The next frame starts with CCA again.
    assert_ok!(core.phy_mut().offload_results.push_back(Ok(Some(AckResult::default()))));
    assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2B])));
    assert_eq!((core.phy().tx_attempts, core.phy().forced_tx), (6, 3));
    // Without an ACK request (software ACK PHY): sent once, forced.
    let mut software = assert_some!(core_of::<SoftwareTx, false>());
    assert_ok!(software.set_force_tx_after_failed_cca(1));
    for _ in 0..5_u8 {
        assert_ok!(software.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    }
    assert_ok!(block_on(software.transmit_csma(&[0x41, 0x88, 0x2D])));
    assert_eq!((software.phy().tx_attempts, software.phy().forced_tx), (5, 1));
}

/// Retransmissions of a forced frame go out without CCA (the frame's whole
/// retry budget, as the Silicon Labs stack documents) but each after its own
/// random backoff, never back to back.
#[test]
fn forced_retransmissions_keep_their_random_backoff() {
    let mut core = assert_some!(core_of::<AckWaitTx, false>());
    assert_ok!(core.set_pib(pib::Attribute::MacMaxFrameRetries, pib::Value::U8(3)));
    assert_ok!(core.set_pib(pib::Attribute::MacMaxCsmaBackoffs, pib::Value::U8(0)));
    assert_ok!(core.set_force_tx_after_failed_cca(1));
    assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    assert_eq!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])), Err(MacError::NoAck));
    // One assessment (the failed round), then four transmissions without CCA.
    assert_eq!((core.phy().tx_attempts, core.phy().forced_tx), (1, 4));
    // A backoff before the assessment and before each forced transmission
    // (the deterministic generator draws no zero slot count here).
    assert_eq!(core.phy().delays, 5);
    assert!(core.phy().delayed_us >= u32::from(core.phy().delays - 1) * UNIT_BACKOFF_PERIOD_US);
}

#[test]
fn forced_transmission_counts_are_bounded() {
    let mut core = assert_some!(core_of::<AckWaitTx, false>());
    assert_eq!(core.set_force_tx_after_failed_cca(4), Err(MacError::InvalidParameter));
    assert_ok!(core.set_force_tx_after_failed_cca(0));
    assert_ok!(core.set_force_tx_after_failed_cca(3));
    // A reset keeps the stack setting (it is no PIB attribute).
    assert_ok!(core.mlme_reset(true));
    for _ in 0..8_u8 {
        assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    }
    assert_ok!(core.set_pib(pib::Attribute::MacMaxCsmaBackoffs, pib::Value::U8(1)));
    assert_ok!(core.phy_mut().offload_results.push_back(Ok(Some(AckResult::default()))));
    assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])));
    assert_eq!((core.phy().tx_attempts, core.phy().forced_tx), (6, 1));
}

#[test]
fn ack_wait_offload_stops_after_configured_retries() {
    let mut core = assert_some!(core_of::<AckWaitTx, false>());
    assert_ok!(core.set_pib(pib::Attribute::MacMaxFrameRetries, pib::Value::U8(1)));

    assert_eq!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])), Err(MacError::NoAck));
    assert_eq!(core.phy().tx_attempts, 2);
}

#[test]
fn busy_software_ack_is_not_fatal() {
    let mut core = assert_some!(associated_core());
    core.phy_mut().ack_result = Err(PhyError::ChannelBusy);
    let incoming = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xCC],
        sequence:      0x2A,
        src_addr_mode: AddressMode::Short,
    }));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&incoming, 180))))));

    let indication = assert_ok!(block_on(core.receive_data(5_000)));

    assert_eq!(indication.payload.as_slice(), [0xCC]);
    assert!(core.phy().sent_acks.is_empty());
}

#[test]
fn hardware_ack_error_other_than_busy_is_reported() {
    let mut core = assert_some!(associated_core());
    core.phy_mut().ack_result = Err(PhyError::Hardware);
    let incoming = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0xCC],
        sequence:      0x2A,
        src_addr_mode: AddressMode::Short,
    }));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&incoming, 180))))));

    assert_eq!(block_on(core.receive_data(5_000)).map(|_| ()), Err(MacError::RadioError));
}

// ── Poll policy ─────────────────────────────────────────────

#[test]
fn extended_fallback_repeats_an_empty_short_poll_with_the_eui64() {
    let mut core = assert_some!(associated_core_of::<SoftwareTx, true>());
    let first = core.pib().dsn();
    let second = first.wrapping_add(1);
    let incoming = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   false,
        dst_address:   &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     ShortAddress::new(0x0000),
        payload:       &[0x5A],
        sequence:      0x50,
        src_addr_mode: AddressMode::Short,
    }));
    let rx = &mut core.phy_mut().rx_frames;
    assert_ok!(rx.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, first], 255))))));
    assert_ok!(rx.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x12, 0x00, second], 255))))));
    assert_ok!(rx.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&incoming, 150))))));

    let frame = assert_some!(assert_ok!(block_on(core.poll())));

    assert_eq!(frame.as_slice(), [0x5A]);
    assert_eq!(core.phy().tx_attempts, 2);
    // The second Data Request carries the extended source address.
    let last = core.phy().last_tx.as_slice();
    assert_eq!(last.get(1).map(|control| control & 0xC0), Some(0xC0));
    assert_eq!(last.last(), Some(&0x04));
}

#[test]
fn extended_fallback_failure_does_not_mask_an_empty_first_poll() {
    let mut core = assert_some!(associated_core_of::<SoftwareTx, true>());
    assert_ok!(core.set_pib(pib::Attribute::MacMaxFrameRetries, pib::Value::U8(0)));
    let first = core.pib().dsn();
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, first], 255)))))
    );

    // The extended-source poll gets no ACK: reported as "no data".
    assert!(assert_ok!(block_on(core.poll())).is_none());
    assert_eq!(core.phy().tx_attempts, 2);
}

/// A joined device's poll (`mlme_poll_joined`) is not repeated with the
/// EUI-64 source: the parent keys a joined child's frames by its short
/// address. Join/rejoin keep the fallback through `mlme_poll`.
#[test]
fn joined_poll_never_repeats_with_the_extended_source() {
    let mut core = assert_some!(associated_core_of::<SoftwareTx, true>());
    let first = core.pib().dsn();
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, first], 255)))))
    );

    assert!(assert_ok!(block_on(core.mlme_poll_joined())).is_none());
    assert_eq!(core.phy().tx_attempts, 1, "one Data Request per poll");
    let last = core.phy().last_tx.as_slice();
    assert_eq!(last.get(1).map(|control| control & 0xC0), Some(0x80), "short source address");
}

#[test]
fn default_poll_never_repeats_with_the_extended_source() {
    let mut core = assert_some!(associated_core());
    let first = core.pib().dsn();
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, first], 255)))))
    );

    assert!(assert_ok!(block_on(core.poll())).is_none());
    assert_eq!(core.phy().tx_attempts, 1);
}

#[test]
fn active_scan_skips_a_busy_channel_and_continues() {
    let mut core = assert_some!(core());
    for _ in 0..=core.pib().max_csma_backoffs() {
        assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    }
    let beacon = [
        0x00, 0x80, 0x55, 0x3C, 0x5A, 0x4B, 0x3C, 0xFF, 0xCF, 0x00, 0x00, 0x00, 0x22, 0x84, 1, 2, 3, 4, 5, 6, 7, 8, 0,
        0, 0, 0x09,
    ];
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&beacon, 200))))));
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(None)));

    let confirm = assert_ok!(block_on(core.scan(&MlmeScanRequest {
        scan_type:     ScanType::Active,
        channel_mask:  ChannelMask::new((1 << 15) | (1 << 16)),
        scan_duration: 3,
    })));

    assert_eq!(confirm.pan_descriptors.len(), 1);
    assert_eq!(confirm.pan_descriptors.first().map(|descriptor| descriptor.channel), Some(16));
    assert_eq!(core.phy().channel, 11);
}

#[test]
fn end_device_start_is_validated_then_unsupported() {
    let mut core = assert_some!(core());
    let mut req = router_start(15);
    req.channel = 27;
    assert_eq!(block_on(MacDriver::mlme_start(&mut core, req)), Err(MacError::InvalidParameter));
    assert_eq!(block_on(MacDriver::mlme_start(&mut core, router_start(15))), Err(MacError::Unsupported));
    assert_eq!(core.phy().channel, 11);
}

// ── Parent role ─────────────────────────────────────────────

fn router_start(channel: u8) -> MlmeStartRequest {
    MlmeStartRequest {
        pan_id: PAN,
        channel,
        beacon_order: 15,
        superframe_order: 15,
        pan_coordinator: false,
        battery_life_ext: false,
    }
}

fn parent_core() -> Option<ParentCore> { parent_core_of() }

fn parent_core_of<const REPORT: u8>() -> Option<ParentCoreOf<REPORT>> {
    let mut core = ParentCoreOf::<REPORT>::new_custom(TestPhy::new(), MacPib::new(IEEE, 1, 2)).ok()?;
    core.start(&router_start(15)).ok()?;
    core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ROUTER)).ok()?;
    Some(core)
}

fn child_response() -> MlmeAssociateResponse {
    MlmeAssociateResponse {
        device_address: CHILD,
        short_address:  CHILD_SHORT,
        status:         AssociationStatus::Success,
    }
}

fn rx<const REPORT: u8>(core: &mut ParentCoreOf<REPORT>, frame: &[u8]) {
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(frame, 200))))));
}

fn extended_data_request(sequence: u8) -> heapless::Vec<u8, 24> {
    build_data_request(sequence, &MacAddress::Short(PAN, ROUTER), &CHILD)
}

fn short_data_request(sequence: u8) -> heapless::Vec<u8, 24> {
    build_data_request_short(sequence, &MacAddress::Short(PAN, ROUTER), CHILD_SHORT)
}

#[test]
fn parent_start_programs_the_radio_and_rejects_coordinator_starts() {
    let mut core = assert_ok!(ParentCore::new_custom(TestPhy::new(), MacPib::new(IEEE, 1, 2)));
    let mut coordinator = router_start(20);
    coordinator.pan_coordinator = true;
    // A PAN-coordinator start needs the `pan-coordinator` feature and
    // short address 0x0000; this core is a router (0x0001 below).
    let expected = if cfg!(feature = "pan-coordinator") { MacError::InvalidParameter } else { MacError::Unsupported };
    assert_eq!(core.start(&coordinator), Err(expected));
    assert_eq!(core.phy().channel, 11);

    assert_ok!(block_on(MacDriver::mlme_start(&mut core, router_start(20))));

    assert_eq!(core.phy().channel, 20);
    assert_eq!(core.pib().pan_id(), PAN);
    assert_eq!(core.get_pib(pib::Attribute::MacRxOnWhenIdle), pib::Value::Bool(true));
    assert_eq!(core.phy().rx_on_when_idle, Some(true));
    assert!(MacDriver::capabilities(&core).router);
}

#[cfg(feature = "pan-coordinator")]
#[test]
fn pan_coordinator_start_with_short_address_zero() {
    let mut core = assert_ok!(ParentCore::new_custom(TestPhy::new(), MacPib::new(IEEE, 1, 2)));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x0000))));
    let mut coordinator = router_start(25);
    coordinator.pan_coordinator = true;
    assert_ok!(block_on(MacDriver::mlme_start(&mut core, coordinator)));
    assert_eq!(core.phy().channel, 25);
    assert_eq!(core.pib().pan_id(), PAN);
    assert!(MacDriver::capabilities(&core).coordinator);
}

#[test]
fn parent_delivers_association_response_on_extended_data_request() {
    let mut core = assert_some!(parent_core());
    assert_ok!(core.associate_response(child_response()));
    let response_sequence = core.pib().dsn();
    rx(&mut core, &extended_data_request(0x10));
    rx(&mut core, &[0x02, 0x00, response_sequence]);

    let event = assert_ok!(block_on(core.command_event(10_000)));

    assert_eq!(
        event,
        MacCommandEvent::AssociationResponseDelivery(MlmeAssociateResponseDelivery {
            device_address: CHILD,
            short_address:  CHILD_SHORT,
            status:         AssociationStatus::Success,
            result:         Ok(()),
        })
    );
    // The software ACK to the Data Request announced the response.
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x10, true)]);
    assert_eq!(parse_association_response(&core.phy().last_tx), Some((CHILD_SHORT, 0)));

    // The transaction is gone: the next poll is ACKed without FP.
    rx(&mut core, &extended_data_request(0x11));
    let next = assert_ok!(block_on(core.command_event(10_000)));
    assert!(matches!(next, MacCommandEvent::DataRequest(_)));
    assert_eq!(core.phy().sent_acks.last(), Some(&(0x11, false)));
}

#[test]
fn parent_retries_an_unacknowledged_association_response_on_the_next_poll() {
    let mut core = assert_some!(parent_core());
    assert_ok!(core.set_pib(pib::Attribute::MacMaxFrameRetries, pib::Value::U8(0)));
    assert_ok!(core.associate_response(child_response()));
    rx(&mut core, &extended_data_request(0x10));

    // No ACK for the response: the poll itself is reported, the
    // transaction stays queued with Frame Pending armed.
    let poll = assert_ok!(block_on(core.command_event(10_000)));
    assert!(matches!(poll, MacCommandEvent::DataRequest(_)));

    rx(&mut core, &extended_data_request(0x11));
    let response_sequence = core.pib().dsn();
    rx(&mut core, &[0x02, 0x00, response_sequence]);
    let delivery = assert_ok!(block_on(core.command_event(10_000)));
    assert!(matches!(
        delivery,
        MacCommandEvent::AssociationResponseDelivery(MlmeAssociateResponseDelivery {
            device_address: _,
            result:         Ok(()),
            short_address:  _,
            status:         _,
        })
    ));
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x10, true), (0x11, true)]);
}

#[test]
fn parent_expires_association_transactions_without_listening() {
    let mut core = assert_some!(parent_core());
    assert_ok!(core.associate_response(child_response()));
    let persistence = u32::from(core.pib().transaction_persistence_time());
    core.phy_mut().now_us = 123 + persistence * 960 * 16;

    let event = assert_ok!(block_on(core.command_event(0)));

    assert!(matches!(
        event,
        MacCommandEvent::AssociationResponseDelivery(MlmeAssociateResponseDelivery {
            device_address: _,
            result:         Err(MacError::TransactionExpired),
            short_address:  _,
            status:         _,
        })
    ));
    assert_eq!(block_on(core.command_event(0)), Err(MacError::NoData));
    assert_eq!(core.phy().tx_attempts, 0);
}

#[test]
fn parent_holds_association_transactions_for_the_persistence_time_set() {
    let mut core = assert_some!(parent_core());
    // 3 s, as a host's INDIRECT_TRANSMISSION_TIMEOUT: 196 unit periods.
    let units = pib::transaction_persistence_units(3_000);
    assert_ok!(MacDriver::set_transaction_persistence_time(&mut core, units));
    assert_eq!(core.pib().transaction_persistence_time(), units);
    assert_ok!(core.associate_response(child_response()));
    let lifetime_us = u32::from(units) * 960 * 16;

    core.phy_mut().now_us = 123 + lifetime_us - 1;
    assert_eq!(block_on(core.command_event(0)), Err(MacError::NoData));
    core.phy_mut().now_us = 123 + lifetime_us;
    let event = assert_ok!(block_on(core.command_event(0)));
    assert!(matches!(
        event,
        MacCommandEvent::AssociationResponseDelivery(MlmeAssociateResponseDelivery {
            device_address: _,
            result:         Err(MacError::TransactionExpired),
            short_address:  _,
            status:         _,
        })
    ));

    // A reset with the default PIB restores 0x01F4.
    assert_ok!(core.reset(true));
    assert_eq!(core.pib().transaction_persistence_time(), pib::DEFAULT_TRANSACTION_PERSISTENCE_TIME);
}

#[test]
fn parent_software_frame_pending_follows_indirect_data_queue() {
    let mut core = assert_some!(parent_core());
    let child = MacAddress::Short(PAN, CHILD_SHORT);
    assert_ok!(core.set_frame_pending(child, true));
    rx(&mut core, &short_data_request(0x20));

    let event = assert_ok!(block_on(core.command_event(10_000)));

    assert!(matches!(event, MacCommandEvent::DataRequest(_)), "expected a Data Request event");
    let MacCommandEvent::DataRequest(indication) = event else { return };
    assert_eq!(indication.source_address, child);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x20, true)]);

    assert_ok!(core.set_frame_pending(child, false));
    rx(&mut core, &short_data_request(0x21));
    assert_ok!(block_on(core.command_event(10_000)));
    assert_eq!(core.phy().sent_acks.last(), Some(&(0x21, false)));
}

#[test]
fn parent_frame_pending_table_rejects_invalid_and_overflowing_children() {
    let mut core = assert_some!(parent_core());
    assert_eq!(
        core.set_frame_pending(MacAddress::Short(PanId::new(0x9999), CHILD_SHORT), true),
        Err(MacError::InvalidParameter)
    );
    assert_eq!(
        core.set_frame_pending(MacAddress::Short(PAN, ShortAddress::new(0xFFFF)), true),
        Err(MacError::InvalidParameter)
    );
    assert_ok!(core.set_frame_pending(MacAddress::Short(PAN, ShortAddress::new(1)), true));
    assert_ok!(core.set_frame_pending(MacAddress::Short(PAN, ShortAddress::new(2)), true));
    assert_eq!(
        core.set_frame_pending(MacAddress::Short(PAN, ShortAddress::new(3)), true),
        Err(MacError::TransactionOverflow)
    );
}

#[test]
fn parent_with_hardware_auto_ack_arms_the_phy_pending_table() {
    let mut core = assert_some!(parent_core());
    core.phy_mut().capabilities.hardware_auto_ack = true;
    assert_ok!(core.associate_response(child_response()));
    assert_ok!(core.set_frame_pending(MacAddress::Short(PAN, CHILD_SHORT), true));
    rx(&mut core, &extended_data_request(0x10));
    let response_sequence = core.pib().dsn();
    rx(&mut core, &[0x02, 0x00, response_sequence]);

    assert_ok!(block_on(core.command_event(10_000)));

    // The PHY acknowledged the poll; the software never sends an ACK.
    assert!(core.phy().sent_acks.is_empty());
    assert_eq!(core.phy().hw_pending.as_slice(), [
        (MacAddress::Extended(PAN, CHILD), true),
        (MacAddress::Short(PAN, CHILD_SHORT), true),
        (MacAddress::Extended(PAN, CHILD), false),
    ]);
    assert_ok!(core.reset(false));
    assert!(core.phy().hw_pending_cleared);
}

/// A received poll as a `hardware_auto_ack` PHY reports it.
fn rx_auto_acked<const REPORT: u8>(core: &mut ParentCoreOf<REPORT>, frame: &[u8], acked_without_frame_pending: bool) {
    let mut received = assert_ok!(PhyRxFrame::from_slice(frame, 200));
    received.set_acked_without_frame_pending(acked_without_frame_pending);
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(received))));
}

fn polled<const REPORT: u8>(core: &mut ParentCoreOf<REPORT>) -> Option<MlmeDataRequestIndication> {
    let MacCommandEvent::DataRequest(indication) = block_on(core.command_event(10_000)).ok()? else {
        return None;
    };
    Some(indication)
}

/// Two polls, marked and unmarked, through an auto-ACK `TestPhy` whose
/// `POLL_ACK_REPORT` is `REPORT`.
fn auto_acked<const REPORT: u8>() -> Option<AutoAcked> {
    let mut core = parent_core_of::<REPORT>()?;
    core.phy_mut().capabilities.hardware_auto_ack = true;
    rx_auto_acked(&mut core, &short_data_request(0x22), true);
    rx_auto_acked(&mut core, &short_data_request(0x23), false);
    let polls = [polled(&mut core)?, polled(&mut core)?];
    Some((
        polls.map(|poll| (poll.acked_without_frame_pending, poll.ack_frame_pending)),
        core.phy().sent_acks.is_empty(),
    ))
}

/// Every Data Request event carries its own ACK's Frame Pending
/// decision for the data path, from the software ACK or from the PHY's
/// auto-ACK mark; the exact value for the host as far as the PHY's
/// `POLL_ACK_REPORT` vouches for its marks.
#[test]
fn parent_data_request_events_carry_their_ack_decision() {
    let mut core = assert_some!(parent_core());
    let child = MacAddress::Short(PAN, CHILD_SHORT);
    rx(&mut core, &short_data_request(0x20));
    let unmarked = assert_some!(polled(&mut core));
    assert!(unmarked.acked_without_frame_pending);
    assert_eq!(unmarked.ack_frame_pending, Some(false));
    assert_ok!(core.set_frame_pending(child, true));
    rx(&mut core, &short_data_request(0x21));
    let pending = assert_some!(polled(&mut core));
    assert!(!pending.acked_without_frame_pending);
    assert_eq!(pending.ack_frame_pending, Some(true), "the software ACK knows");
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x20, false), (0x21, true)]);

    // Auto-ACK PHYs: (mark, acked_without, ack_frame_pending) per mode.
    // `Unknown` (a mark that may be wrong): marks hold frames back,
    // nothing is reported.
    assert_eq!(auto_acked::<0>(), Some(([(true, None), (false, None)], true)));
    // `MarkedClear`: only a mark is a value.
    assert_eq!(auto_acked::<1>(), Some(([(true, Some(false)), (false, None)], true)));
    // `Exact`: an unmarked poll had FP = 1.
    assert_eq!(auto_acked::<2>(), Some(([(true, Some(false)), (false, Some(true))], true)));
}

/// Without the address filter (promiscuous) an auto-ACK PHY sends no
/// ACK, so even an `Exact` PHY's unmarked poll is no FP = 1.
#[test]
fn a_promiscuous_parent_reports_no_auto_ack_decision() {
    let mut core = assert_some!(parent_core_of::<2>());
    core.phy_mut().capabilities.hardware_auto_ack = true;
    assert_ok!(core.set_pib(pib::Attribute::MacPromiscuousMode, pib::Value::Bool(true)));
    rx_auto_acked(&mut core, &short_data_request(0x26), false);
    let poll = assert_some!(polled(&mut core));
    assert!(!poll.acked_without_frame_pending);
    assert_eq!(poll.ack_frame_pending, None);
}

/// An Association Response armed after the auto-ACK told the device
/// "nothing pending" is not sent to that poll (the device is no longer
/// listening); the next poll, acknowledged with Frame Pending, gets it.
#[test]
fn parent_keeps_an_association_response_for_a_poll_acked_without_frame_pending() {
    let mut core = assert_some!(parent_core());
    core.phy_mut().capabilities.hardware_auto_ack = true;
    assert_ok!(core.associate_response(child_response()));
    rx_auto_acked(&mut core, &extended_data_request(0x10), true);

    let stale = assert_some!(polled(&mut core));
    assert_eq!(stale.source_address, MacAddress::Extended(PAN, CHILD));
    assert_eq!(core.phy().tx_attempts, 0, "no response to the stale poll");

    rx_auto_acked(&mut core, &extended_data_request(0x11), false);
    let response_sequence = core.pib().dsn();
    rx(&mut core, &[0x02, 0x00, response_sequence]);
    assert!(matches!(
        assert_ok!(block_on(core.command_event(10_000))),
        MacCommandEvent::AssociationResponseDelivery(MlmeAssociateResponseDelivery {
            device_address: _,
            result:         Ok(()),
            short_address:  _,
            status:         _,
        })
    ));
    assert_eq!(parse_association_response(&core.phy().last_tx), Some((CHILD_SHORT, 0)));
}

#[test]
fn parent_reports_beacon_requests_and_orphans_without_acking() {
    let mut core = assert_some!(parent_core());
    rx(&mut core, &build_beacon_request(0x30));
    rx(&mut core, &build_orphan_notification(0x31, &CHILD));

    assert!(matches!(assert_ok!(block_on(core.command_event(10_000))), MacCommandEvent::BeaconRequest(_)));
    let event = assert_ok!(block_on(core.command_event(10_000)));
    assert!(matches!(event, MacCommandEvent::OrphanNotification(_)), "expected an orphan notification");
    let MacCommandEvent::OrphanNotification(orphan) = event else { return };
    assert_eq!(orphan.orphan_address, CHILD);
    assert!(core.phy().sent_acks.is_empty());
}

#[test]
fn parent_reports_association_requests_and_keeps_data_for_mcps() {
    let mut core = assert_some!(parent_core());
    let data = assert_ok!(build_data_frame(&DataFrame {
        ack_request:   true,
        dst_address:   &MacAddress::Short(PAN, ROUTER),
        frame_pending: false,
        own_extended:  &[0; 8],
        own_short:     CHILD_SHORT,
        payload:       &[0xDA],
        sequence:      0x40,
        src_addr_mode: AddressMode::Short,
    }));
    rx(&mut core, &data);
    rx(
        &mut core,
        &build_association_request(
            0x41,
            &MacAddress::Short(PAN, ROUTER),
            &CHILD,
            &CapabilityInfo::new().with_allocate_address(true),
        ),
    );

    let event = assert_ok!(block_on(core.command_event(10_000)));
    assert!(matches!(event, MacCommandEvent::AssociationRequest(_)), "expected an association request");
    let MacCommandEvent::AssociationRequest(request) = event else { return };
    assert_eq!(request.device_address, CHILD);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x40, false), (0x41, false)]);
    // The data frame heard while listening is delivered once, unACKed
    // a second time.
    let indication = assert_ok!(block_on(core.receive_data(1_000)));
    assert_eq!(indication.payload.as_slice(), [0xDA]);
    assert_eq!(core.phy().sent_acks.len(), 2);
}

#[test]
fn parent_beacon_and_orphan_responses_use_shared_builders() {
    let mut core = assert_some!(parent_core());
    let zigbee_payload = [0x00, 0x22, 0x84, 1, 2, 3, 4, 5, 6, 7, 8, 0xFF, 0xFF, 0xFF, 0x00];
    let mut beacon = MlmeBeaconResponse::new(assert_some!(pib::Payload::from_slice(&zigbee_payload)));
    beacon.association_permit = true;
    assert_ok!(block_on(core.beacon_response(beacon)));
    let sent = core.phy().last_tx.clone();
    let descriptor = assert_some!(parse_beacon(15, &sent, 0));
    assert_eq!(descriptor.coord_address, MacAddress::Short(PAN, ROUTER));
    assert!(descriptor.superframe_spec.association_permit);

    // A non-member orphan is ignored without transmitting.
    let attempts = core.phy().tx_attempts;
    assert_ok!(block_on(core.orphan_response(MlmeOrphanResponse {
        orphan_address:    CHILD,
        short_address:     CHILD_SHORT,
        associated_member: false,
    })));
    assert_eq!(core.phy().tx_attempts, attempts);

    let sequence = core.pib().dsn();
    rx(&mut core, &[0x02, 0x00, sequence]);
    assert_ok!(block_on(core.orphan_response(MlmeOrphanResponse {
        orphan_address:    CHILD,
        short_address:     CHILD_SHORT,
        associated_member: true,
    })));
    let (_, coordinator, orphan) = assert_some!(parse_coordinator_realignment_orphan_response(&core.phy().last_tx));
    assert_eq!(coordinator, IEEE);
    assert_eq!(orphan, CHILD);
}

#[test]
fn parent_indirect_data_requires_an_indirect_unicast_in_our_pan() {
    let mut core = assert_some!(parent_core());
    let request = |dst, indirect| McpsDataRequest {
        src_addr_mode: AddressMode::Short,
        dst_address:   dst,
        payload:       &[0x01],
        msdu_handle:   1,
        tx_options:    TxOptions::new().with_ack_tx(true).with_indirect(indirect),
    };
    let child = MacAddress::Short(PAN, CHILD_SHORT);
    assert_eq!(block_on(core.indirect_data(&request(child, false))).map(|_| ()), Err(MacError::InvalidParameter));
    assert_eq!(
        block_on(core.indirect_data(&request(MacAddress::Short(PAN, ShortAddress::new(0xFFFF)), true))).map(|_| ()),
        Err(MacError::InvalidParameter)
    );

    let sequence = core.pib().dsn();
    rx(&mut core, &[0x02, 0x00, sequence]);
    assert_ok!(block_on(core.indirect_data(&request(child, true))));
    // Sent directly with an ACK request to the polling child.
    assert_eq!(core.phy().last_tx.first().map(|control| control & (1 << 5_u8)), Some(1 << 5_u8));
}

fn unicast_data(sequence: u8, source: u16, destination: u16, payload: u8) -> Option<PhyRxFrame> {
    let frame = build_data_frame(&DataFrame {
        ack_request: true,
        dst_address: &MacAddress::Short(PanId::new(0x1234), ShortAddress::new(destination)),
        frame_pending: false,
        own_extended: &[0; 8],
        own_short: ShortAddress::new(source),
        payload: &[payload],
        sequence,
        src_addr_mode: AddressMode::Short,
    })
    .ok()?;
    PhyRxFrame::from_slice(&frame, 190).ok()
}

#[test]
fn ack_window_drops_frames_addressed_to_other_devices() {
    let mut core = assert_some!(associated_core());
    let rx = &mut core.phy_mut().rx_frames;
    assert_ok!(rx.push_back(Ok(Some(assert_some!(unicast_data(0x50, 0x2222, 0x9999, 0x01))))));
    assert_ok!(rx.push_back(Ok(Some(assert_some!(unicast_data(0x51, 0x2222, 0x5678, 0x02))))));
    assert_ok!(rx.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x2A], 255))))));

    assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])));

    // Only the frame for us is ACKed and retained.
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x51, false)]);
    assert_eq!(assert_some!(core.take_pending_data()).as_slice(), [0x02]);
    assert!(core.take_pending_data().is_none());
}

#[test]
fn end_device_acknowledges_but_drops_unicast_mac_commands() {
    let mut core = assert_some!(associated_core());
    // Command, ACK request, PAN ID compression, short source/destination.
    let command = [0x63, 0x88, 0x60, 0x34, 0x12, 0x78, 0x56, 0x00, 0x00, 0x08];
    let rx = &mut core.phy_mut().rx_frames;
    assert_ok!(rx.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&command, 200))))));
    assert_ok!(rx.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x2A], 255))))));

    assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])));

    assert_eq!(core.phy().sent_acks.as_slice(), [(0x60, false)]);
    assert!(core.take_pending_rx().is_none());
}

#[test]
fn poll_response_evicts_the_oldest_frame_when_pending_rx_is_full() {
    let mut core = assert_some!(associated_core());
    let rx = &mut core.phy_mut().rx_frames;
    assert_ok!(rx.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x12, 0x00, 0x01], 255))))));
    for index in 0..5 {
        assert_ok!(rx.push_back(Ok(Some(assert_some!(unicast_data(0x60 + index, 0x2222, 0x5678, index))))));
    }
    assert_ok!(rx.push_back(Ok(Some(assert_some!(unicast_data(0x70, 0x0000, 0x5678, 0xEE))))));

    let frame = assert_some!(assert_ok!(block_on(core.poll())));

    assert_eq!(frame.as_slice(), [0xEE]);
    // Frames 0 and 1 were evicted to make room (queue depth 4).
    for expected in 2..5 {
        let indication = assert_ok!(block_on(core.receive_data(1_000)));
        assert_eq!(indication.payload.as_slice(), [expected]);
    }
    assert!(core.take_pending_rx().is_none());
}

/// Frame Pending Imm-Ack for the first Data Request (DSN 1).
fn pending_ack() -> Option<PhyRxFrame> { PhyRxFrame::from_slice(&[0x12, 0x00, 0x01], 255).ok() }

#[test]
fn poll_within_caps_the_response_window_at_the_callers_deadline() {
    let mut core = assert_some!(associated_core());
    core.phy_mut().tx_duration_us = 4_000;
    let rx = &mut core.phy_mut().rx_frames;
    assert_ok!(rx.push_back(Ok(Some(assert_some!(pending_ack())))));
    assert_ok!(rx.push_back(Ok(Some(assert_some!(unicast_data(0x70, 0x0000, 0x5678, 0xEE))))));

    let frame = assert_some!(assert_ok!(block_on(core.poll_within(10_000))));

    assert_eq!(frame.as_slice(), [0xEE]);
    // 10 ms budget - 4 ms transmit, below POLL_RESPONSE_WAIT_US (30 ms).
    assert_eq!(core.phy().rx_timeouts.last(), Some(&6_000));
}

#[test]
fn poll_listens_for_the_backend_default_window_after_frame_pending() {
    let mut core = assert_some!(associated_core());
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_some!(pending_ack())))));

    assert!(assert_ok!(block_on(core.poll_within(1_000_000))).is_none());

    assert_eq!(core.phy().rx_timeouts.last(), Some(&<TestPhy as RadioPhy>::POLL_RESPONSE_WAIT_US));
}

#[test]
fn poll_listens_for_the_runtime_configured_window_after_frame_pending() {
    let mut core = assert_some!(associated_core());
    core.phy_mut().poll_wait_us = Some(12_000);
    let rx = &mut core.phy_mut().rx_frames;
    assert_ok!(rx.push_back(Ok(Some(assert_some!(pending_ack())))));
    assert_ok!(rx.push_back(Ok(Some(assert_some!(unicast_data(0x70, 0x0000, 0x5678, 0xEE))))));

    let frame = assert_some!(assert_ok!(block_on(core.poll_within(1_000_000))));

    assert_eq!(frame.as_slice(), [0xEE]);
    assert_eq!(core.phy().rx_timeouts.last(), Some(&12_000));
}

#[test]
fn poll_runtime_window_is_still_capped_at_the_callers_deadline() {
    let mut core = assert_some!(associated_core());
    core.phy_mut().poll_wait_us = Some(250_000);
    core.phy_mut().tx_duration_us = 4_000;
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_some!(pending_ack())))));

    assert!(assert_ok!(block_on(core.poll_within(10_000))).is_none());

    assert_eq!(core.phy().rx_timeouts.last(), Some(&6_000));
}

#[test]
fn poll_within_leaves_a_response_after_the_deadline_with_the_radio() {
    let mut core = assert_some!(associated_core());
    core.phy_mut().tx_duration_us = 1_000;
    let rx = &mut core.phy_mut().rx_frames;
    assert_ok!(rx.push_back(Ok(Some(assert_some!(pending_ack())))));
    assert_ok!(rx.push_back(Ok(Some(assert_some!(unicast_data(0x70, 0x0000, 0x5678, 0xEE))))));

    // The Data Request (and its ACK) used the whole budget.
    assert!(assert_ok!(block_on(core.poll_within(1_000))).is_none());
    // The late response was neither received, acknowledged nor consumed.
    assert!(core.phy().sent_acks.is_empty());
    assert_eq!(core.phy().rx_frames.len(), 1);
    let indication = assert_ok!(block_on(core.receive_data(1_000)));
    assert_eq!(indication.payload.as_slice(), [0xEE]);
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x70, false)]);
}

#[test]
fn poll_within_keeps_a_frame_retained_after_the_deadline_queued() {
    let mut core = assert_some!(associated_core());
    core.phy_mut().tx_duration_us = 1_000;
    let rx = &mut core.phy_mut().rx_frames;
    // Heard during the Data Request's ACK wait, after the deadline.
    assert_ok!(rx.push_back(Ok(Some(assert_some!(unicast_data(0x70, 0x0000, 0x5678, 0xEE))))));
    assert_ok!(rx.push_back(Ok(Some(assert_some!(pending_ack())))));

    assert!(assert_ok!(block_on(core.poll_within(1_000))).is_none());
    // Acknowledged when it was heard; still queued, not lost.
    assert_eq!(core.phy().sent_acks.as_slice(), [(0x70, false)]);
    let indication = assert_ok!(block_on(core.receive_data(1_000)));
    assert_eq!(indication.payload.as_slice(), [0xEE]);
}

#[test]
fn rx_queue_wraps_and_evicts_the_oldest_frame() {
    let frame = |tag: u8| PhyRxFrame::from_slice(&[tag], 0).ok();
    let tags = |queue: &mut RxQueue<3>| {
        let mut out = heapless::Vec::<u8, 3>::new();
        while let Some(popped) = queue.pop_front() {
            out.push(*popped.as_slice().first()?).ok()?;
        }
        Some(out)
    };

    let mut queue = RxQueue::<3>::new();
    assert!(queue.is_empty() && queue.front().is_none());
    for tag in 1..=4 {
        queue.push_back(assert_some!(frame(tag)));
    }
    // Full: pushing 4 evicted 1; the ring has wrapped once.
    assert_eq!(queue.len(), 3);
    assert_eq!(assert_some!(tags(&mut queue)).as_slice(), [2, 3, 4]);

    queue.push_back(assert_some!(frame(5)));
    queue.push_back(assert_some!(frame(6)));
    queue.push_front(assert_some!(frame(7)));
    assert_eq!(assert_some!(tags(&mut queue)).as_slice(), [7, 5, 6]);

    queue.push_back(assert_some!(frame(8)));
    queue.push_back(assert_some!(frame(9)));
    queue.push_back(assert_some!(frame(10)));
    // Full: the front insertion evicts the oldest frame (8).
    queue.push_front(assert_some!(frame(11)));
    assert_eq!(assert_some!(tags(&mut queue)).as_slice(), [11, 9, 10]);

    queue.push_back(assert_some!(frame(12)));
    queue.drop_front();
    queue.clear();
    assert!(queue.is_empty() && queue.pop_front().is_none());
    queue.drop_front();
    assert_eq!(queue.len(), 0);
}

#[test]
fn rx_queue_receives_in_place_and_removes_in_order() {
    let frame = |tag: u8| PhyRxFrame::from_slice(&[tag], 0).ok();
    let tags = |queue: &mut RxQueue<3>| {
        let mut out = heapless::Vec::<u8, 3>::new();
        while let Some(popped) = queue.pop_front() {
            out.push(*popped.as_slice().first()?).ok()?;
        }
        Some(out)
    };

    let mut queue = RxQueue::<3>::new();
    // A received frame that is not committed leaves the queue unchanged.
    queue.push_back(assert_some!(frame(1)));
    *assert_some!(queue.rx_slot()) = assert_some!(frame(2));
    assert_eq!(assert_some!(queue.received()).as_slice(), [2]);
    assert_eq!(queue.len(), 1);
    *assert_some!(queue.rx_slot()) = assert_some!(frame(3));
    queue.commit_back();
    assert_eq!(assert_some!(tags(&mut queue)).as_slice(), [1, 3]);

    // Receiving into a full queue evicts the oldest frame, even if the
    // new frame is then not retained.
    for tag in 4..=6 {
        queue.push_back(assert_some!(frame(tag)));
    }
    *assert_some!(queue.rx_slot()) = assert_some!(frame(7));
    assert_eq!(queue.len(), 2);
    // A front commit lands ahead of the retained frames.
    queue.commit_front();
    assert_eq!(assert_some!(tags(&mut queue)).as_slice(), [7, 5, 6]);

    // Removal keeps the other frames in order, across the wrap.
    for tag in 8..=10 {
        queue.push_back(assert_some!(frame(tag)));
    }
    queue.remove(1);
    assert_eq!(queue.len(), 2);
    queue.push_back(assert_some!(frame(11)));
    queue.remove(2);
    queue.remove(0);
    assert_eq!(assert_some!(tags(&mut queue)).as_slice(), [10]);
}

#[test]
fn a_sniffer_receives_every_frame_as_heard_and_acknowledges_none() {
    let mut core = assert_some!(core());
    let mut frame = PhyRxFrame::EMPTY;
    assert_eq!(block_on(core.raw_receive(1_000, &mut frame)), Err(MacError::InvalidParameter), "not promiscuous");
    assert!(core.phy().rx_timeouts.is_empty(), "the radio was not asked");

    assert_ok!(core.set_pib(pib::Attribute::MacPromiscuousMode, pib::Value::Bool(true)));
    for (lqi, bytes) in [(180_u8, FOREIGN_FRAME_BEACON_REQUEST), (90, FOREIGN_FRAME_DATA)] {
        assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(bytes, lqi))))));
        assert_eq!(block_on(core.raw_receive(1_000, &mut frame)), Ok(true));
        assert_eq!((frame.as_slice(), frame.lqi()), (bytes, lqi));
    }
    assert_eq!(block_on(core.raw_receive(2_000, &mut frame)), Ok(false), "nothing heard");
    assert_eq!(core.phy().rx_timeouts.as_slice(), [1_000, 1_000, 2_000]);
    assert!(core.phy().sent_acks.is_empty());
    assert_eq!(core.phy().last_tx.len(), 0, "nothing sent");
}

#[test]
fn transmissions_are_counted_with_their_retries_and_busy_channels() {
    let mut core = assert_some!(core());
    assert_eq!(core.counters(), Some(MacCounters::new()));
    // Acknowledged on the second attempt.
    assert_ok!(core.phy_mut().rx_frames.push_back(Ok(None)));
    assert_ok!(
        core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&[0x02, 0x00, 0x2A], 255)))))
    );
    assert_ok!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2A])));
    // Never acknowledged: three attempts.
    assert_ok!(core.set_pib(pib::Attribute::MacMaxFrameRetries, pib::Value::U8(2)));
    assert_eq!(block_on(core.transmit_acknowledged(&[0x61, 0x88, 0x2B])), Err(MacError::NoAck));
    // Sent after two busy assessments, without an ACK request.
    assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    assert_ok!(core.phy_mut().tx_results.push_back(Err(PhyError::ChannelBusy)));
    assert_ok!(block_on(core.transmit_csma(&[0x41, 0x88, 0x2C])));

    let counted = assert_some!(core.counters());
    assert_eq!(
        (counted.tx_unicast_success, counted.tx_unicast_failed, counted.tx_unicast_retries),
        (1, 1, 3),
        "{counted:?}"
    );
    assert_eq!((counted.tx_broadcast, counted.cca_failures), (1, 2), "{counted:?}");
}

#[test]
fn received_data_frames_are_counted_by_destination() {
    let mut core = assert_some!(core());
    assert_ok!(core.set_pib(pib::Attribute::MacPanId, pib::Value::PanId(PAN)));
    assert_ok!(core.set_pib(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x0042))));
    let [pan_low, pan_high] = PAN.get().to_le_bytes();
    let broadcast = [0x41, 0x88, 1, pan_low, pan_high, 0xFF, 0xFF, 0x34, 0x12, 0xAA];
    let unicast = [0x41, 0x88, 2, pan_low, pan_high, 0x42, 0x00, 0x34, 0x12, 0xBB];
    for frame in [broadcast, unicast, broadcast] {
        assert_ok!(core.phy_mut().rx_frames.push_back(Ok(Some(assert_ok!(PhyRxFrame::from_slice(&frame, 200))))));
        assert_ok!(block_on(core.receive_data(1_000)));
    }
    let counted = assert_some!(core.counters());
    assert_eq!((counted.rx_broadcast, counted.rx_unicast), (2, 1), "{counted:?}");
}
