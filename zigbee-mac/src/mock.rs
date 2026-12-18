//! Mock MAC backend for unit testing.
//!
//! Implements `MacDriver` with configurable responses — no hardware required.
//! Use this to test NWK, APS, ZCL, and BDB logic without a radio.
//!
//! Its queues and histories have fixed capacities; an entry that does not
//! fit any more is dropped, as a radio's full receive queue drops a frame.

#[cfg(test)] mod tests;

use crate::{
    AssociationStatus,
    EdList,
    EdValue,
    MacCapabilities,
    MacCommandEvent,
    MacCounters,
    MacDriver,
    MacError,
    MacFrame,
    McpsDataConfirm,
    McpsDataIndication,
    McpsDataRequest,
    MlmeAssociateConfirm,
    MlmeAssociateRequest,
    MlmeAssociateResponse,
    MlmeAssociateResponseDelivery,
    MlmeBeaconResponse,
    MlmeDisassociateRequest,
    MlmeOrphanResponse,
    MlmeScanConfirm,
    MlmeScanRequest,
    MlmeStartRequest,
    PanDescriptor,
    PanDescriptorList,
    ParentMacDriver,
    PhyRxFrame,
    PlatformServices,
    ScanType,
    frames,
    pib::{self, MAX_SCAN_DURATION},
    sealed::SealedParent,
};
use core::{
    future::{self, Future},
    mem,
};
use heapless::Vec;
use zigbee_crypto::{Aes128Forward, AesKey, ForwardAesProvider, SoftwareAes128};
use zigbee_types::{Channel, ChannelMask, IeeeAddress, MacAddress, PanId, ShortAddress, TxPower};

/// The association fields of the mock's PIB.
#[derive(Debug)]
struct Association {
    /// `macAssociatedPANCoord`.
    associated_pan_coord: bool = false,
    /// `macCoordShortAddress`.
    coord_short_address:  ShortAddress = ShortAddress::new(0xFFFF),
    /// `macAssociationPermit`.
    permit:               bool = false,
}

/// Configurable mock MAC for stack testing.
///
/// # Example
/// ```rust,no_run,ignore
/// let mut mock = Mac::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
///
/// // Pre-configure a beacon to be returned during scan
/// mock.add_beacon(PanDescriptor::new(
///     15,
///     MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x0000)),
///     200,
///     false,
///     SuperframeSpec::default(),
///     beacon_payload, // a `ZigbeeBeaconPayload`
/// ));
///
/// // Use mock with NWK layer
/// let nwk = NwkLayer::new(mock, DeviceType::Router);
/// ```
pub struct Mac {
    /// AES keyings through [`ForwardAesProvider`].
    aes_keyings:                 u32 = 0,
    /// The response MLME-ASSOCIATE returns.
    associate_response:          Option<MlmeAssociateConfirm> = None,
    /// The association attributes.
    association:                 Association = Association { .. },
    /// Recorded MLME-ASSOCIATE.responses.
    association_responses:       Vec<MlmeAssociateResponse, 8> = Vec::new(),
    /// `macAutoRequest`.
    auto_request:                bool = true,
    /// `macBeaconPayload`.
    beacon_payload:              pib::Payload = pib::Payload::new(),
    /// Recorded beacon responses.
    beacon_responses:            Vec<MlmeBeaconResponse, 8> = Vec::new(),
    /// `phyCurrentChannel`.
    channel:                     u8 = 11,
    /// MAC command events for [`MacDriver::mac_command_event`].
    command_queue:               Vec<MacCommandEvent, 8> = Vec::new(),
    /// What the mock counted ([`MacDriver::counters`]).
    counters:                    MacCounters = MacCounters::new(),
    /// `macDSN`.
    dsn:                         u8 = 0,
    /// [`MacDriver::set_force_tx_after_failed_cca`] as set.
    force_tx_after_failed_cca:   u8 = 0,
    /// `macExtendedAddress`.
    ieee_address:                IeeeAddress,
    /// Recorded Frame Pending updates.
    indirect_pending_history:    Vec<(MacAddress, bool), 16> = Vec::new(),
    /// Polls issued through [`MacDriver::mlme_poll_joined`].
    joined_polls:                u32 = 0,
    /// Recorded MLME-ORPHAN.responses.
    orphan_responses:            Vec<MlmeOrphanResponse, 8> = Vec::new(),
    /// `macPANId`.
    pan_id:                      PanId = PanId::new(0xFFFF),
    /// MLME-POLLs requested.
    poll_count:                  u32 = 0,
    /// Simulated delay before the next poll result.
    poll_delay_us:               u32 = 0,
    /// MLME-POLLs still to fail.
    poll_failures:               u32 = 0,
    /// Frames the next MLME-POLLs return.
    poll_queue:                  Vec<MacFrame, 8> = Vec::new(),
    /// `macPromiscuousMode`.
    promiscuous:                 bool = false,
    /// State of the entropy source (xorshift32, never 0).
    random_state:                u32,
    /// Frames for [`MacDriver::raw_receive`] (a sniffer's).
    raw_rx_queue:                Vec<PhyRxFrame, 8> = Vec::new(),
    /// Simulated delay before the next direct data indication.
    rx_delay_us:                 u32 = 0,
    /// `macRxOnWhenIdle`.
    rx_on_when_idle:             bool = false,
    /// Frames for [`MacDriver::mcps_data_indication`].
    rx_queue:                    Vec<McpsDataIndication, 8> = Vec::new(),
    /// `MacDriver::rx_retransmissions_rejected` as reported.
    rx_retransmissions_rejected: Option<u32> = None,
    /// Beacons an active or passive scan finds.
    scan_beacons:                PanDescriptorList = Vec::new(),
    /// Energies an ED scan measures.
    scan_energy:                 EdList = Vec::new(),
    /// `macShortAddress`.
    short_address:               ShortAddress = ShortAddress::new(0xFFFF),
    /// The mock clock in µs.
    time_micros:                 u32 = 0,
    /// Timed transmission (`timed-tx`): `None` unsupported, else whether
    /// every instant is met.
    #[cfg(feature = "timed-tx")]
    timed_tx:                    Option<bool> = None,
    /// Frames sent with [`MacDriver::transmit_raw_at`] (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    timed_tx_history:            Vec<TimedTxRecord, 8> = Vec::new(),
    /// `macTransactionPersistenceTime`.
    transaction_persistence:     u16 = pib::DEFAULT_TRANSACTION_PERSISTENCE_TIME,
    /// MCPS-DATA requests still to fail.
    tx_failures:                 u32 = 0,
    /// Transmitted frames.
    tx_history:                  Vec<TxRecord, 16> = Vec::new(),
    /// Frames MLME-RESETs took out of `tx_history` since the last
    /// `clear_tx_history`.
    tx_history_before_reset:     Vec<TxRecord, 16> = Vec::new(),
    /// `phyTransmitPower` in dBm.
    tx_power:                    i8 = 0,
    /// A short address whose next acknowledged frames get no ACK, and how
    /// many ([`Mac::set_tx_failures_to`]).
    unacknowledged:              Option<(ShortAddress, u32)> = None,
}

/// A frame sent with [`MacDriver::transmit_raw_at`] (`timed-tx`).
#[cfg(feature = "timed-tx")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TimedTxRecord {
    /// Requested start instant.
    pub at_us:     u32,
    /// Mock clock when the call was made.
    pub called_us: u32,
    /// Complete MAC frame without FCS.
    pub frame:     Vec<u8, 127>,
}

/// Record of a transmitted frame (for test assertions).
#[derive(Debug)]
#[non_exhaustive]
pub struct TxRecord {
    /// The frame requested an acknowledgement.
    pub ack_requested: bool,
    /// Destination address.
    pub dst:           MacAddress,
    /// Frame Pending of the frame.
    pub frame_pending: bool,
    /// The request's MSDU handle.
    pub handle:        u8,
    /// The frame went out indirectly.
    pub indirect:      bool,
    /// The MAC payload.
    pub payload:       MacFrame,
    /// Length of the MAC payload.
    pub payload_len:   usize,
}

impl Mac {
    /// Add a beacon that will be returned during active/passive scan.
    #[inline]
    pub fn add_beacon(&mut self, pd: PanDescriptor) { push_or_drop(&mut self.scan_beacons, pd); }

    /// Add an energy measurement for ED scan.
    #[inline]
    pub fn add_energy(&mut self, ed: EdValue) { push_or_drop(&mut self.scan_energy, ed); }

    /// Number of AES keys set up through this MAC's
    /// [`ForwardAesProvider`] (one per CCM* operation).
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn aes_keyings(&self) -> u32 { self.aes_keyings }

    /// `macAssociationPermit`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn association_permit(&self) -> bool { self.association.permit }

    /// Every MLME-ASSOCIATE.response this MAC was asked to emit.
    #[inline]
    #[must_use = "the responses are only read"]
    pub fn association_responses(&self) -> &[MlmeAssociateResponse] { &self.association_responses }

    /// Every beacon response this MAC was asked to emit.
    #[inline]
    #[must_use = "the responses are only read"]
    pub fn beacon_responses(&self) -> &[MlmeBeaconResponse] { &self.beacon_responses }

    /// `phyCurrentChannel`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn channel(&self) -> u8 { self.channel }

    /// Forget the recorded Frame Pending updates (a long run makes more of
    /// them than [`Self::indirect_pending_history`] holds, and a full history
    /// fails the next update with `MacError::TransactionOverflow`).
    #[inline]
    pub fn clear_indirect_pending_history(&mut self) { self.indirect_pending_history.clear(); }

    /// Clear TX history (also [`Self::tx_history_before_reset`]).
    #[inline]
    pub fn clear_tx_history(&mut self) {
        self.tx_history.clear();
        self.tx_history_before_reset.clear();
    }

    /// Enqueue a management/command event for `mac_command_event`.
    #[inline]
    pub fn enqueue_command_event(&mut self, event: MacCommandEvent) { push_or_drop(&mut self.command_queue, event); }

    /// Enqueue a frame that will be returned by the next MLME-POLL.
    #[inline]
    pub fn enqueue_poll_response(&mut self, frame: MacFrame) { push_or_drop(&mut self.poll_queue, frame); }

    /// Enqueue a frame for [`MacDriver::raw_receive`], as the radio hears it
    /// on its channel (the MPDU without FCS).
    #[inline]
    pub fn enqueue_raw(&mut self, frame: PhyRxFrame) { push_or_drop(&mut self.raw_rx_queue, frame); }

    /// Enqueue a frame that will be delivered via `mcps_data_indication`.
    #[inline]
    pub fn enqueue_rx(&mut self, ind: McpsDataIndication) { push_or_drop(&mut self.rx_queue, ind); }

    /// [`MacDriver::set_force_tx_after_failed_cca`] as last set (the mock
    /// never assesses the channel).
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn force_tx_after_failed_cca(&self) -> u8 { self.force_tx_after_failed_cca }

    /// Every Frame Pending update this MAC was asked to make.
    #[inline]
    #[must_use = "the history is only read"]
    pub fn indirect_pending_history(&self) -> &[(MacAddress, bool)] { &self.indirect_pending_history }

    /// Polls issued through [`MacDriver::mlme_poll_joined`] (also counted
    /// by `poll_count`).
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn joined_poll_count(&self) -> u32 { self.joined_polls }

    /// Create a new mock MAC with the given IEEE address.
    #[inline]
    #[must_use = "the MAC is only built"]
    pub const fn new(ieee_address: IeeeAddress) -> Self {
        let [a0, a1, a2, a3, a4, a5, a6, a7] = ieee_address;
        let random_state = u32::from_le_bytes([a0, a1, a2, a3]) ^ u32::from_le_bytes([a4, a5, a6, a7]) ^ 0xA536_6B4D;
        Self { ieee_address, random_state: random_state.max(1), .. }
    }

    /// Every MLME-ORPHAN.response this MAC was asked to emit, including the
    /// "not my child" decisions that transmit nothing.
    #[inline]
    #[must_use = "the responses are only read"]
    pub fn orphan_responses(&self) -> &[MlmeOrphanResponse] { &self.orphan_responses }

    /// Number of MLME-POLL requests issued.
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn poll_count(&self) -> u32 { self.poll_count }

    /// `macPromiscuousMode`.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub const fn promiscuous(&self) -> bool { self.promiscuous }

    /// Frames still queued for later MLME-POLLs (see
    /// [`Self::enqueue_poll_response`]).
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn queued_poll_responses(&self) -> usize { self.poll_queue.len() }

    /// MLME-ASSOCIATE.response: record it and queue its delivery.
    fn record_association_response(&mut self, rsp: MlmeAssociateResponse) -> Result<(), MacError> {
        if self.association_responses.is_full() || self.command_queue.is_full() {
            return Err(MacError::TransactionOverflow);
        }
        let delivery = MlmeAssociateResponseDelivery {
            device_address: rsp.device_address,
            result:         Ok(()),
            short_address:  rsp.short_address,
            status:         rsp.status,
        };
        self.association_responses.push(rsp).or(Err(MacError::TransactionOverflow))?;
        self.command_queue
            .push(MacCommandEvent::AssociationResponseDelivery(delivery))
            .or(Err(MacError::TransactionOverflow))
    }

    /// MLME-ORPHAN.response: record the decision either way; only an
    /// associated member results in a Coordinator Realignment on the air.
    fn record_orphan_response(&mut self, rsp: MlmeOrphanResponse) -> Result<(), MacError> {
        let MlmeOrphanResponse { associated_member, orphan_address, short_address } = rsp;
        self.orphan_responses.push(rsp).or(Err(MacError::TransactionOverflow))?;
        if !associated_member {
            return Ok(());
        }
        let frame = frames::build_coordinator_realignment_orphan_response(
            self.dsn,
            self.pan_id,
            self.short_address,
            &self.ieee_address,
            self.channel,
            &orphan_address,
            short_address,
        )
        .or(Err(MacError::InvalidParameter))?;
        self.dsn = self.dsn.wrapping_add(1);
        let record = TxRecord {
            ack_requested: true,
            dst:           MacAddress::Extended(PanId::BROADCAST, orphan_address),
            frame_pending: false,
            handle:        0,
            indirect:      false,
            payload:       MacFrame::from_slice(&frame).ok_or(MacError::FrameTooLong)?,
            payload_len:   frame.len(),
        };
        self.tx_history.push(record).or(Err(MacError::TransactionOverflow))
    }

    /// The scan's confirm; a `ScanDuration` above 14 is refused as the
    /// radio MAC refuses it.
    fn scan(&self, req: &MlmeScanRequest) -> Result<MlmeScanConfirm, MacError> {
        if req.scan_duration > MAX_SCAN_DURATION {
            return Err(MacError::InvalidParameter);
        }
        let pan_descriptors: PanDescriptorList = match req.scan_type {
            ScanType::Ed => return Ok(MlmeScanConfirm::energy(self.scan_energy.clone())),
            // Filter beacons by channel mask.
            ScanType::Active | ScanType::Passive => self
                .scan_beacons
                .iter()
                .filter(|pd| req.channel_mask.contains(Channel::from_number(pd.channel).unwrap_or(Channel::Ch11)))
                .cloned()
                .collect(),
            // Orphan scan: the first beacon, if any.
            ScanType::Orphan => self.scan_beacons.first().cloned().into_iter().collect(),
        };
        if pan_descriptors.is_empty() {
            return Err(MacError::NoBeacon);
        }
        Ok(MlmeScanConfirm::pans(req.scan_type, pan_descriptors))
    }

    /// Set the response that will be returned for MLME-ASSOCIATE.
    #[inline]
    pub const fn set_associate_response(&mut self, rsp: MlmeAssociateConfirm) { self.associate_response = Some(rsp); }

    /// MLME-SET of the attributes the mock keeps; the others are accepted
    /// and ignored.
    fn set_attribute(&mut self, attr: pib::Attribute, value: pib::Value) -> Result<(), MacError> {
        match attr {
            pib::Attribute::MacShortAddress => {
                self.short_address = value.as_short_address().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacPanId => {
                self.pan_id = value.as_pan_id().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacExtendedAddress => {
                self.ieee_address = value.as_extended_address().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacCoordShortAddress => {
                self.association.coord_short_address = value.as_short_address().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacAssociatedPanCoord => {
                self.association.associated_pan_coord = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacRxOnWhenIdle => {
                self.rx_on_when_idle = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacAssociationPermit => {
                self.association.permit = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacAutoRequest => {
                self.auto_request = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::PhyCurrentChannel => {
                self.channel = value.as_u8().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::PhyTransmitPower => {
                if let Some(power) = value.as_i8() {
                    self.tx_power = power;
                }
            },
            pib::Attribute::MacPromiscuousMode => {
                self.promiscuous = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacBeaconPayload => {
                if let pib::Value::Payload(payload) = value {
                    self.beacon_payload = payload;
                }
            },
            pib::Attribute::MacTransactionPersistenceTime => {
                self.transaction_persistence = value.as_u16().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacDsn => {
                self.dsn = value.as_u8().ok_or(MacError::InvalidParameter)?;
            },
            pib::Attribute::MacCoordExtendedAddress
            | pib::Attribute::MacBeaconOrder
            | pib::Attribute::MacSuperframeOrder
            | pib::Attribute::MacBeaconPayloadLength
            | pib::Attribute::MacMaxCsmaBackoffs
            | pib::Attribute::MacMinBe
            | pib::Attribute::MacMaxBe
            | pib::Attribute::MacMaxFrameRetries
            | pib::Attribute::MacMaxFrameTotalWaitTime
            | pib::Attribute::MacResponseWaitTime
            | pib::Attribute::MacBsn
            | pib::Attribute::PhyChannelsSupported
            | pib::Attribute::PhyCcaMode
            | pib::Attribute::PhyCurrentPage => {},
        }
        Ok(())
    }

    /// Set the simulated delay before the next poll result.
    #[inline]
    pub const fn set_poll_delay_us(&mut self, delay_us: u32) { self.poll_delay_us = delay_us; }

    /// Fail the next `count` MLME-POLL requests with `MacError::NoAck`.
    #[inline]
    pub const fn set_poll_failures(&mut self, count: u32) { self.poll_failures = count; }

    /// Set the simulated delay before the next direct data indication.
    #[inline]
    pub const fn set_rx_delay_us(&mut self, delay_us: u32) { self.rx_delay_us = delay_us; }

    /// What `MacDriver::rx_retransmissions_rejected` reports (`None`: a MAC
    /// that does not detect retransmissions, the default).
    #[inline]
    pub const fn set_rx_retransmissions_rejected(&mut self, rejected: Option<u32>) {
        self.rx_retransmissions_rejected = rejected;
    }

    /// Set the mock clock.
    #[inline]
    pub const fn set_time_micros(&mut self, now_us: u32) { self.time_micros = now_us; }

    /// Enable timed transmission (`timed-tx`). `meets_instants` is `true`
    /// for a radio that meets every instant; `false` makes every
    /// [`MacDriver::transmit_raw_at`] report a missed instant.
    #[cfg(feature = "timed-tx")]
    #[inline]
    pub const fn set_timed_tx(&mut self, meets_instants: bool) { self.timed_tx = Some(meets_instants); }

    /// Fail the next `count` MCPS-DATA transmissions with `MacError::NoAck`.
    ///
    /// Models a parent that has gone out of range, so callers can exercise
    /// their bounded transmit-failure recovery without hardware.
    #[inline]
    pub const fn set_tx_failures(&mut self, count: u32) { self.tx_failures = count; }

    /// Fail the next `count` acknowledged MCPS-DATA transmissions to `dst`
    /// with `MacError::NoAck`; frames to other devices go out.
    ///
    /// Models a neighbour that misses a few frames (interference, a busy
    /// receiver) while the rest of the network is heard.
    #[inline]
    pub const fn set_tx_failures_to(&mut self, dst: ShortAddress, count: u32) {
        self.unacknowledged = if count == 0 { None } else { Some((dst, count)) };
    }

    /// The recorded MLME-ASSOCIATE.responses, oldest first, which the MAC
    /// then forgets: a run with more joins than
    /// [`Self::association_responses`] holds takes them as they come, as a
    /// full record refuses the next response with
    /// `MacError::TransactionOverflow`.
    #[inline]
    #[must_use = "the responses are taken to be read"]
    pub fn take_association_responses(&mut self) -> Vec<MlmeAssociateResponse, 8> {
        mem::take(&mut self.association_responses)
    }

    /// The frames sent with [`MacDriver::transmit_raw_at`], oldest first,
    /// which the MAC then forgets (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    #[must_use = "the frames are taken to be read"]
    pub fn take_timed_tx_history(&mut self) -> Vec<TimedTxRecord, 8> { mem::take(&mut self.timed_tx_history) }

    /// Frames sent with [`MacDriver::transmit_raw_at`] (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    #[must_use = "the history is only read"]
    pub fn timed_tx_history(&self) -> &[TimedTxRecord] { &self.timed_tx_history }

    /// `macTransactionPersistenceTime` as last set (MLME-SET or
    /// [`MacDriver::set_transaction_persistence_time`]; 0x01F4 after a reset
    /// with the default PIB).
    #[inline]
    #[must_use = "the time is only read"]
    pub const fn transaction_persistence_time(&self) -> u16 { self.transaction_persistence }

    /// MCPS-DATA: record the frame, or fail it while failures are pending.
    ///
    /// A payload whose MAC frame does not fit a PSDU is refused with
    /// [`MacError::FrameTooLong`], as the radio MAC refuses it.
    fn transmit(&mut self, req: &McpsDataRequest<'_>) -> Result<McpsDataConfirm, MacError> {
        frames::build_data_frame(&frames::DataFrame {
            ack_request:   req.tx_options.ack_tx(),
            dst_address:   &req.dst_address,
            frame_pending: req.tx_options.frame_pending(),
            own_extended:  &self.ieee_address,
            own_short:     self.short_address,
            payload:       req.payload,
            sequence:      self.dsn,
            src_addr_mode: req.src_addr_mode,
        })
        .or(Err(MacError::FrameTooLong))?;
        let payload = MacFrame::from_slice(req.payload).ok_or(MacError::FrameTooLong)?;
        let ack_requested = req.tx_options.ack_tx();
        if let Some(remaining) = self.tx_failures.checked_sub(1) {
            self.tx_failures = remaining;
            self.counters.sent(ack_requested, false);
            return Err(MacError::NoAck);
        }
        if let Some((dst, count)) = self.unacknowledged
            && ack_requested
            && matches!(req.dst_address, MacAddress::Short(_, short) if short == dst)
        {
            self.unacknowledged = count.checked_sub(1).filter(|left| *left > 0).map(|left| (dst, left));
            self.counters.sent(ack_requested, false);
            return Err(MacError::NoAck);
        }
        self.counters.sent(ack_requested, true);
        push_or_drop(&mut self.tx_history, TxRecord {
            ack_requested: req.tx_options.ack_tx(),
            dst: req.dst_address,
            frame_pending: req.tx_options.frame_pending(),
            handle: req.msdu_handle,
            indirect: req.tx_options.indirect(),
            payload,
            payload_len: req.payload.len(),
        });
        self.dsn = self.dsn.wrapping_add(1);
        Ok(McpsDataConfirm::new(req.msdu_handle))
    }

    /// Get all transmitted frames for verification.
    #[inline]
    #[must_use = "the history is only read"]
    pub fn tx_history(&self) -> &[TxRecord] { &self.tx_history }

    /// Frames that MLME-RESETs (which clear [`Self::tx_history`]) took out
    /// of the history since the last [`Self::clear_tx_history`], oldest
    /// first: e.g. a NWK Leave a factory reset sent just before resetting
    /// the MAC.
    #[inline]
    #[must_use = "the history is only read"]
    pub fn tx_history_before_reset(&self) -> &[TxRecord] { &self.tx_history_before_reset }
}

impl ForwardAesProvider for Mac {
    #[inline]
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ {
        self.aes_keyings = self.aes_keyings.wrapping_add(1);
        SoftwareAes128::new(key)
    }
}

impl PlatformServices for Mac {
    #[inline]
    fn delay_micros(&mut self, duration_us: u32) -> impl Future<Output = ()> {
        self.time_micros = self.time_micros.wrapping_add(duration_us);
        future::ready(())
    }

    #[inline]
    fn fill_random(&mut self, output: &mut [u8]) -> Result<(), MacError> {
        for chunk in output.chunks_mut(4) {
            let mut value = self.random_state;
            value ^= value << 13_u32;
            value ^= value >> 17_u32;
            value ^= value << 5_u32;
            self.random_state = value.max(1);
            for (byte, random) in chunk.iter_mut().zip(value.to_le_bytes()) {
                *byte = random;
            }
        }
        Ok(())
    }

    #[inline]
    fn monotonic_micros(&self) -> u32 { self.time_micros }
}

impl MacDriver for Mac {
    #[inline]
    fn capabilities(&self) -> MacCapabilities {
        MacCapabilities {
            coordinator:       true,
            hardware_security: false,
            max_payload:       102,
            router:            true,
            tx_power_max:      TxPower::new(20),
            tx_power_min:      TxPower::new(-20),
        }
    }

    /// Frames sent through MCPS-DATA (a failure the mock was told to make
    /// counts as unacknowledged) and data frames handed up; the mock has
    /// no retransmissions and no clear-channel assessment.
    #[inline]
    fn counters(&self) -> Option<MacCounters> { Some(self.counters) }

    #[inline]
    fn mac_command_event(&mut self) -> impl Future<Output = Result<MacCommandEvent, MacError>> {
        future::ready(if self.command_queue.is_empty() {
            Err(MacError::NoData)
        } else {
            Ok(self.command_queue.remove(0))
        })
    }

    #[inline]
    fn mac_command_event_timeout(
        &mut self,
        _timeout_us: u32,
    ) -> impl Future<Output = Result<MacCommandEvent, MacError>> {
        self.mac_command_event()
    }

    #[inline]
    fn mcps_data(&mut self, req: McpsDataRequest<'_>) -> impl Future<Output = Result<McpsDataConfirm, MacError>> {
        future::ready(self.transmit(&req))
    }

    #[inline]
    fn mcps_data_indication(&mut self) -> impl Future<Output = Result<McpsDataIndication, MacError>> {
        // In a real impl this would block. Mock just returns error.
        let queued = if self.rx_queue.is_empty() { Err(MacError::Other) } else { Ok(self.rx_queue.swap_remove(0)) };
        // A timed MAC stamps the end of every frame it hands over: here the
        // mock clock at delivery, unless the frame carries its own time.
        #[cfg(feature = "timed-tx")]
        let delivered = queued.map(|mut indication| {
            if self.timed_tx.is_some() && indication.payload.rx_end_us() == 0 {
                indication.payload = indication.payload.with_rx_end_us(self.time_micros);
            }
            indication
        });
        #[cfg(not(feature = "timed-tx"))]
        let delivered = queued;
        if let Ok(indication) = delivered.as_ref() {
            self.counters.received(&indication.dst_address);
        }
        future::ready(delivered)
    }

    #[inline]
    async fn mcps_data_indication_timeout(&mut self, timeout_us: u32) -> Result<McpsDataIndication, MacError> {
        if self.rx_delay_us >= timeout_us {
            self.time_micros = self.time_micros.wrapping_add(timeout_us);
            return Err(MacError::NoData);
        }
        self.time_micros = self.time_micros.wrapping_add(self.rx_delay_us);
        self.rx_delay_us = 0;
        self.mcps_data_indication().await
    }

    #[inline]
    async fn mcps_indirect_data(&mut self, req: McpsDataRequest<'_>) -> Result<McpsDataConfirm, MacError> {
        if !req.tx_options.indirect() {
            return Err(MacError::InvalidParameter);
        }
        self.mcps_data(req).await
    }

    #[inline]
    fn mlme_associate(
        &mut self,
        req: MlmeAssociateRequest,
    ) -> impl Future<Output = Result<MlmeAssociateConfirm, MacError>> {
        self.channel = req.channel;
        self.pan_id = req.coord_address.pan_id();
        if let MacAddress::Short(_, coordinator) = req.coord_address {
            self.association.coord_short_address = coordinator;
        }
        let confirm = self.associate_response.clone().ok_or(MacError::NoAck);
        if let Ok(accepted) = confirm.as_ref()
            && accepted.status == AssociationStatus::Success
        {
            self.short_address = accepted.short_address;
            self.association.associated_pan_coord = true;
        }
        future::ready(confirm)
    }

    #[inline]
    fn mlme_associate_response(&mut self, rsp: MlmeAssociateResponse) -> impl Future<Output = Result<(), MacError>> {
        future::ready(self.record_association_response(rsp))
    }

    #[inline]
    fn mlme_beacon_response(&mut self, rsp: MlmeBeaconResponse) -> impl Future<Output = Result<(), MacError>> {
        future::ready(self.beacon_responses.push(rsp).or(Err(MacError::TransactionOverflow)))
    }

    #[inline]
    fn mlme_disassociate(&mut self, _req: MlmeDisassociateRequest) -> impl Future<Output = Result<(), MacError>> {
        self.short_address = ShortAddress::new(0xFFFF);
        self.pan_id = PanId::new(0xFFFF);
        self.association.coord_short_address = ShortAddress::new(0xFFFF);
        self.association.associated_pan_coord = false;
        future::ready(Ok(()))
    }

    #[inline]
    fn mlme_get(&self, attr: pib::Attribute) -> impl Future<Output = Result<pib::Value, MacError>> {
        future::ready(Ok(match attr {
            pib::Attribute::MacShortAddress => pib::Value::ShortAddress(self.short_address),
            pib::Attribute::MacPanId => pib::Value::PanId(self.pan_id),
            pib::Attribute::MacExtendedAddress => pib::Value::ExtendedAddress(self.ieee_address),
            pib::Attribute::MacCoordShortAddress => pib::Value::ShortAddress(self.association.coord_short_address),
            pib::Attribute::MacAssociatedPanCoord => pib::Value::Bool(self.association.associated_pan_coord),
            pib::Attribute::MacRxOnWhenIdle => pib::Value::Bool(self.rx_on_when_idle),
            pib::Attribute::MacAssociationPermit => pib::Value::Bool(self.association.permit),
            pib::Attribute::MacAutoRequest => pib::Value::Bool(self.auto_request),
            pib::Attribute::MacDsn => pib::Value::U8(self.dsn),
            pib::Attribute::PhyCurrentChannel => pib::Value::U8(self.channel),
            pib::Attribute::PhyTransmitPower => pib::Value::I8(self.tx_power),
            pib::Attribute::PhyChannelsSupported => pib::Value::U32(ChannelMask::ALL_2_4GHZ.bits()),
            pib::Attribute::MacPromiscuousMode => pib::Value::Bool(self.promiscuous),
            pib::Attribute::MacBeaconPayload => pib::Value::Payload(self.beacon_payload.clone()),
            pib::Attribute::MacTransactionPersistenceTime => pib::Value::U16(self.transaction_persistence),
            // The attributes the mock does not keep read as 0.
            pib::Attribute::MacCoordExtendedAddress
            | pib::Attribute::MacBeaconOrder
            | pib::Attribute::MacSuperframeOrder
            | pib::Attribute::MacBeaconPayloadLength
            | pib::Attribute::MacMaxCsmaBackoffs
            | pib::Attribute::MacMinBe
            | pib::Attribute::MacMaxBe
            | pib::Attribute::MacMaxFrameRetries
            | pib::Attribute::MacMaxFrameTotalWaitTime
            | pib::Attribute::MacResponseWaitTime
            | pib::Attribute::MacBsn
            | pib::Attribute::PhyCcaMode
            | pib::Attribute::PhyCurrentPage => pib::Value::U8(0),
        }))
    }

    #[inline]
    fn mlme_orphan_response(&mut self, rsp: MlmeOrphanResponse) -> impl Future<Output = Result<(), MacError>> {
        future::ready(self.record_orphan_response(rsp))
    }

    #[inline]
    fn mlme_poll(&mut self) -> impl Future<Output = Result<Option<MacFrame>, MacError>> {
        self.poll_count = self.poll_count.wrapping_add(1);
        future::ready(if let Some(remaining) = self.poll_failures.checked_sub(1) {
            self.poll_failures = remaining;
            Err(MacError::NoAck)
        } else if self.poll_queue.is_empty() {
            Ok(None)
        } else {
            Ok(Some(self.poll_queue.remove(0)))
        })
    }

    #[inline]
    async fn mlme_poll_joined(&mut self) -> Result<Option<MacFrame>, MacError> {
        self.joined_polls = self.joined_polls.wrapping_add(1);
        self.mlme_poll().await
    }

    #[inline]
    async fn mlme_poll_timeout(&mut self, timeout_us: u32) -> Result<Option<MacFrame>, MacError> {
        if self.poll_delay_us >= timeout_us {
            self.poll_count = self.poll_count.wrapping_add(1);
            self.time_micros = self.time_micros.wrapping_add(timeout_us);
            return Ok(None);
        }
        self.time_micros = self.time_micros.wrapping_add(self.poll_delay_us);
        self.poll_delay_us = 0;
        self.mlme_poll().await
    }

    #[inline]
    fn mlme_reset(&mut self, set_default_pib: bool) -> Result<(), MacError> {
        if set_default_pib {
            self.short_address = ShortAddress::new(0xFFFF);
            self.pan_id = PanId::new(0xFFFF);
            self.association = Association { .. };
            self.channel = 11;
            self.rx_on_when_idle = false;
            self.auto_request = true;
            self.dsn = 0;
            self.transaction_persistence = pib::DEFAULT_TRANSACTION_PERSISTENCE_TIME;
        }
        for record in mem::take(&mut self.tx_history) {
            push_or_drop(&mut self.tx_history_before_reset, record);
        }
        self.beacon_responses.clear();
        self.association_responses.clear();
        self.orphan_responses.clear();
        self.indirect_pending_history.clear();
        self.command_queue.clear();
        Ok(())
    }

    #[inline]
    fn mlme_scan(&mut self, req: MlmeScanRequest) -> impl Future<Output = Result<MlmeScanConfirm, MacError>> {
        future::ready(self.scan(&req))
    }

    #[inline]
    fn mlme_set(&mut self, attr: pib::Attribute, value: pib::Value) -> impl Future<Output = Result<(), MacError>> {
        future::ready(self.set_attribute(attr, value))
    }

    #[inline]
    fn mlme_start(&mut self, req: MlmeStartRequest) -> impl Future<Output = Result<(), MacError>> {
        self.pan_id = req.pan_id;
        self.channel = req.channel;
        future::ready(Ok(()))
    }

    /// The oldest frame [`Mac::enqueue_raw`] queued; with none, the mock
    /// clock moves on by `timeout_us` and nothing was heard.
    #[inline]
    fn raw_receive(&mut self, timeout_us: u32, frame: &mut PhyRxFrame) -> impl Future<Output = Result<bool, MacError>> {
        let heard = if !self.promiscuous {
            Err(MacError::InvalidParameter)
        } else if self.raw_rx_queue.is_empty() {
            self.time_micros = self.time_micros.wrapping_add(timeout_us);
            Ok(false)
        } else {
            *frame = self.raw_rx_queue.remove(0);
            Ok(true)
        };
        future::ready(heard)
    }

    #[inline]
    fn rx_retransmissions_rejected(&self) -> Option<u32> { self.rx_retransmissions_rejected }

    #[inline]
    fn set_force_tx_after_failed_cca(&mut self, csma_attempts: u8) -> Result<(), MacError> {
        if csma_attempts > crate::MAX_FORCE_TX_AFTER_FAILED_CCA {
            return Err(MacError::InvalidParameter);
        }
        self.force_tx_after_failed_cca = csma_attempts;
        Ok(())
    }

    #[inline]
    fn set_indirect_data_pending(&mut self, child: MacAddress, pending: bool) -> Result<(), MacError> {
        self.indirect_pending_history.push((child, pending)).or(Err(MacError::TransactionOverflow))
    }

    #[inline]
    fn set_transaction_persistence_time(&mut self, units: u16) -> Result<(), MacError> {
        self.transaction_persistence = units;
        Ok(())
    }

    #[cfg(feature = "timed-tx")]
    #[inline]
    fn timed_tx_supported(&self) -> bool { self.timed_tx.is_some() }

    /// Record the frame and advance the mock clock to its instant; an
    /// instant already passed is missed.
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn transmit_raw_at(&mut self, frame: &[u8], at_us: u32) -> impl Future<Output = Result<(), MacError>> {
        let sent = match self.timed_tx {
            None => Err(MacError::Unsupported),
            Some(false) => Err(MacError::TransactionExpired),
            Some(true) if at_us.wrapping_sub(self.time_micros).cast_signed() < 0_i32 => {
                Err(MacError::TransactionExpired)
            },
            Some(true) => Vec::from_slice(frame).or(Err(MacError::FrameTooLong)).and_then(|bytes| {
                let record = TimedTxRecord { at_us, called_us: self.time_micros, frame: bytes };
                self.timed_tx_history.push(record).or(Err(MacError::TransactionOverflow))?;
                self.time_micros = at_us;
                Ok(())
            }),
        };
        future::ready(sent)
    }
}

// The mock MAC overrides all parent-side primitives (beacon response,
// association response, orphan response, Frame Pending, indirect delivery and
// MAC command events), so it can back a router/parent role in host tests.
impl ParentMacDriver for Mac {}
impl SealedParent for Mac {}

/// Append `item` to `queue`; a full queue drops it.
fn push_or_drop<T, const N: usize>(queue: &mut Vec<T, N>, item: T) { queue.push(item).unwrap_or_else(drop); }
