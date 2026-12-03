//! Mock MAC backend for unit testing.
//!
//! Implements `MacDriver` with configurable responses — no hardware required.
//! Use this to test NWK, APS, ZCL, and BDB logic without a radio.
//!
//! Its queues and histories have fixed capacities; an entry that does not
//! fit any more is dropped, as a radio's full receive queue drops a frame.

#[cfg(feature = "timed-tx")] use crate::gp_reply;
use crate::{
    AssociationStatus,
    EdList,
    EdValue,
    MacCapabilities,
    MacCommandEvent,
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
    PlatformServices,
    ScanType,
    frames,
    pib::{PibAttribute, PibPayload, PibValue},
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
    coord_short_address:  ShortAddress = ShortAddress(0xFFFF),
    /// `macAssociationPermit`.
    permit:               bool = false,
}

/// Armed GP reply support and state (`timed-tx`).
#[cfg(feature = "timed-tx")]
#[derive(Debug)]
struct GpReply {
    /// The armed reply: `SrcID`, MAC frame without FCS, offset in µs.
    armed:     Option<(u32, Vec<u8, 127>, u32)> = None,
    /// Replies the simulated radio sent by itself.
    history:   Vec<TimedTxRecord, 8> = Vec::new(),
    /// Outcome of the last triggered reply.
    outcome:   Option<gp_reply::Outcome> = None,
    /// [`MacDriver::arm_gp_reply`] succeeds.
    supported: bool = false,
}

/// Configurable mock MAC for stack testing.
///
/// # Example
/// ```rust,no_run,ignore
/// let mut mock = MockMac::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
///
/// // Pre-configure a beacon to be returned during scan
/// mock.add_beacon(PanDescriptor {
///     channel: 15,
///     coord_address: MacAddress::Short(PanId(0x1234), ShortAddress(0x0000)),
///     superframe_spec: SuperframeSpec::default(),
///     lqi: 200,
///     security_use: false,
///     zigbee_beacon: ZigbeeBeaconPayload { /* ... */ },
/// });
///
/// // Use mock with NWK layer
/// let nlme = Nlme::new(storage, mock);
/// ```
#[expect(
    clippy::module_name_repetitions,
    reason = "every stack package's tests and kufuchs1/pmg24_rust name `mock::MockMac`; the rename belongs to the \
              integration step"
)]
pub struct MockMac {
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
    beacon_payload:              PibPayload = PibPayload::new(),
    /// Recorded beacon responses.
    beacon_responses:            Vec<MlmeBeaconResponse, 8> = Vec::new(),
    /// `phyCurrentChannel`.
    channel:                     u8 = 11,
    /// MAC command events for [`MacDriver::mac_command_event`].
    command_queue:               Vec<MacCommandEvent, 8> = Vec::new(),
    /// `macDSN`.
    dsn:                         u8 = 0,
    /// Armed GP reply support and state (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    gp_reply:                    GpReply = GpReply { .. },
    /// `macExtendedAddress`.
    ieee_address:                IeeeAddress,
    /// Recorded Frame Pending updates.
    indirect_pending_history:    Vec<(MacAddress, bool), 16> = Vec::new(),
    /// Polls issued through [`MacDriver::mlme_poll_joined`].
    joined_polls:                u32 = 0,
    /// Recorded MLME-ORPHAN.responses.
    orphan_responses:            Vec<MlmeOrphanResponse, 8> = Vec::new(),
    /// `macPANId`.
    pan_id:                      PanId = PanId(0xFFFF),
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
    short_address:               ShortAddress = ShortAddress(0xFFFF),
    /// The mock clock in µs.
    time_micros:                 u32 = 0,
    /// Timed transmission (`timed-tx`): `None` unsupported, else whether
    /// every instant is met.
    #[cfg(feature = "timed-tx")]
    timed_tx:                    Option<bool> = None,
    /// Frames sent with [`MacDriver::transmit_raw_at`] (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    timed_tx_history:            Vec<TimedTxRecord, 8> = Vec::new(),
    /// MCPS-DATA requests still to fail.
    tx_failures:                 u32 = 0,
    /// Transmitted frames.
    tx_history:                  Vec<TxRecord, 16> = Vec::new(),
    /// Frames MLME-RESETs took out of `tx_history` since the last
    /// `clear_tx_history`.
    tx_history_before_reset:     Vec<TxRecord, 16> = Vec::new(),
    /// `phyTransmitPower` in dBm.
    tx_power:                    i8 = 0,
}

/// A frame sent with [`MacDriver::transmit_raw_at`] (`timed-tx`).
#[cfg(feature = "timed-tx")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TimedTxRecord {
    /// AES keyings (see [`MockMac::aes_keyings`]) before the call: lets a
    /// test check that a timed reply went out before the stack decrypted
    /// anything else.
    pub aes_keyings_before: u32,
    /// Requested start instant.
    pub at_us:              u32,
    /// Mock clock when the call was made.
    pub called_us:          u32,
    /// Complete MAC frame without FCS.
    pub frame:              Vec<u8, 127>,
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

impl MockMac {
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

    /// The armed GP reply: `SrcID`, MAC frame without FCS, offset in µs.
    #[cfg(feature = "timed-tx")]
    #[inline]
    #[must_use = "the reply is only read"]
    pub fn armed_gp_reply(&self) -> Option<(u32, &[u8], u32)> {
        self.gp_reply.armed.as_ref().map(|armed| (armed.0, armed.1.as_slice(), armed.2))
    }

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

    /// Enqueue a frame that will be delivered via `mcps_data_indication`.
    #[inline]
    pub fn enqueue_rx(&mut self, ind: McpsDataIndication) { push_or_drop(&mut self.rx_queue, ind); }

    /// GP replies the simulated radio sent by itself (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    #[must_use = "the history is only read"]
    pub fn gp_reply_history(&self) -> &[TimedTxRecord] { &self.gp_reply.history }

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

    /// Frames still queued for later MLME-POLLs (see
    /// [`Self::enqueue_poll_response`]).
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn queued_poll_responses(&self) -> usize { self.poll_queue.len() }

    /// Simulate the radio's receive interrupt for `mac_frame` (MAC header
    /// on, no FCS) ending at `rx_end_us`: an armed reply it triggers is
    /// sent at `rx_end_us` + offset (recorded in
    /// [`Self::gp_reply_history`]), and disarmed. Returns whether it fired.
    #[cfg(feature = "timed-tx")]
    #[inline]
    pub fn radio_receive_gp_trigger(&mut self, mac_frame: &[u8], rx_end_us: u32) -> bool {
        let Some((src_id, frame, offset_us)) =
            self.gp_reply.armed.take_if(|armed| gp_reply::gpdf_triggers_reply(mac_frame, armed.0))
        else {
            return false;
        };
        push_or_drop(&mut self.gp_reply.history, TimedTxRecord {
            aes_keyings_before: self.aes_keyings,
            at_us: rx_end_us.wrapping_add(offset_us),
            called_us: rx_end_us,
            frame,
        });
        self.gp_reply.outcome = Some(gp_reply::Outcome::new(src_id, Ok(()), offset_us));
        true
    }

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

    /// The scan's confirm.
    fn scan(&self, req: &MlmeScanRequest) -> Result<MlmeScanConfirm, MacError> {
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
    fn set_attribute(&mut self, attr: PibAttribute, value: PibValue) -> Result<(), MacError> {
        match attr {
            PibAttribute::MacShortAddress => {
                self.short_address = value.as_short_address().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::MacPanId => {
                self.pan_id = value.as_pan_id().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::MacExtendedAddress => {
                self.ieee_address = value.as_extended_address().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::MacCoordShortAddress => {
                self.association.coord_short_address = value.as_short_address().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::MacAssociatedPanCoord => {
                self.association.associated_pan_coord = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::MacRxOnWhenIdle => {
                self.rx_on_when_idle = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::MacAssociationPermit => {
                self.association.permit = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::MacAutoRequest => {
                self.auto_request = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::PhyCurrentChannel => {
                self.channel = value.as_u8().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::PhyTransmitPower => {
                if let Some(power) = value.as_i8() {
                    self.tx_power = power;
                }
            },
            PibAttribute::MacPromiscuousMode => {
                self.promiscuous = value.as_bool().ok_or(MacError::InvalidParameter)?;
            },
            PibAttribute::MacBeaconPayload => {
                if let PibValue::Payload(payload) = value {
                    self.beacon_payload = payload;
                }
            },
            PibAttribute::MacCoordExtendedAddress
            | PibAttribute::MacBeaconOrder
            | PibAttribute::MacSuperframeOrder
            | PibAttribute::MacBeaconPayloadLength
            | PibAttribute::MacMaxCsmaBackoffs
            | PibAttribute::MacMinBe
            | PibAttribute::MacMaxBe
            | PibAttribute::MacMaxFrameRetries
            | PibAttribute::MacMaxFrameTotalWaitTime
            | PibAttribute::MacResponseWaitTime
            | PibAttribute::MacDsn
            | PibAttribute::MacBsn
            | PibAttribute::MacTransactionPersistenceTime
            | PibAttribute::PhyChannelsSupported
            | PibAttribute::PhyCcaMode
            | PibAttribute::PhyCurrentPage => {},
        }
        Ok(())
    }

    /// Let [`MacDriver::arm_gp_reply`] succeed (`timed-tx`), as on a radio
    /// that starts the reply from its own interrupts.
    #[cfg(feature = "timed-tx")]
    #[inline]
    pub fn set_gp_reply_radio(&mut self, supported: bool) {
        self.gp_reply.supported = supported;
        if !supported {
            self.gp_reply.armed = None;
        }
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

    /// Frames sent with [`MacDriver::transmit_raw_at`] (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    #[must_use = "the history is only read"]
    pub fn timed_tx_history(&self) -> &[TimedTxRecord] { &self.timed_tx_history }

    /// MCPS-DATA: record the frame, or fail it while failures are pending.
    fn transmit(&mut self, req: &McpsDataRequest<'_>) -> Result<McpsDataConfirm, MacError> {
        let payload = MacFrame::from_slice(req.payload).ok_or(MacError::FrameTooLong)?;
        if let Some(remaining) = self.tx_failures.checked_sub(1) {
            self.tx_failures = remaining;
            return Err(MacError::NoAck);
        }
        push_or_drop(&mut self.tx_history, TxRecord {
            ack_requested: req.tx_options.ack_tx,
            dst: req.dst_address,
            frame_pending: req.tx_options.frame_pending,
            handle: req.msdu_handle,
            indirect: req.tx_options.indirect,
            payload,
            payload_len: req.payload.len(),
        });
        self.dsn = self.dsn.wrapping_add(1);
        Ok(McpsDataConfirm::new(req.msdu_handle))
    }

    /// Timed transmission (`timed-tx`): record the frame and advance the
    /// clock to its instant.
    #[cfg(feature = "timed-tx")]
    fn transmit_at(&mut self, frame: &[u8], at_us: u32) -> Result<(), MacError> {
        let Some(meets_instants) = self.timed_tx else {
            return Err(MacError::Unsupported);
        };
        if !meets_instants {
            return Err(MacError::TransactionExpired);
        }
        let record = TimedTxRecord {
            aes_keyings_before: self.aes_keyings,
            at_us,
            called_us: self.time_micros,
            frame: Vec::from_slice(frame).or(Err(MacError::FrameTooLong))?,
        };
        self.timed_tx_history.push(record).or(Err(MacError::TransactionOverflow))?;
        if at_us.wrapping_sub(self.time_micros).cast_signed() > 0_i32 {
            self.time_micros = at_us;
        }
        Ok(())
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

impl ForwardAesProvider for MockMac {
    #[inline]
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ {
        self.aes_keyings = self.aes_keyings.wrapping_add(1);
        SoftwareAes128::new(key)
    }
}

impl PlatformServices for MockMac {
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

impl MacDriver for MockMac {
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn arm_gp_reply(&mut self, src_id: u32, frame: &[u8], offset_us: u32) -> Result<(), MacError> {
        if !self.gp_reply.supported {
            return Err(MacError::Unsupported);
        }
        let reply = Vec::from_slice(frame).or(Err(MacError::FrameTooLong))?;
        self.gp_reply.armed = Some((src_id, reply, offset_us));
        Ok(())
    }

    #[inline]
    fn capabilities(&self) -> MacCapabilities {
        MacCapabilities {
            coordinator:       true,
            hardware_security: false,
            max_payload:       102,
            router:            true,
            tx_power_max:      TxPower(20),
            tx_power_min:      TxPower(-20),
        }
    }

    #[cfg(feature = "timed-tx")]
    #[inline]
    fn disarm_gp_reply(&mut self) { self.gp_reply.armed = None; }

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
        future::ready(if self.rx_queue.is_empty() { Err(MacError::Other) } else { Ok(self.rx_queue.swap_remove(0)) })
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
        if !req.tx_options.indirect {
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
        self.short_address = ShortAddress(0xFFFF);
        self.pan_id = PanId(0xFFFF);
        self.association.coord_short_address = ShortAddress(0xFFFF);
        self.association.associated_pan_coord = false;
        future::ready(Ok(()))
    }

    #[inline]
    fn mlme_get(&self, attr: PibAttribute) -> impl Future<Output = Result<PibValue, MacError>> {
        future::ready(Ok(match attr {
            PibAttribute::MacShortAddress => PibValue::ShortAddress(self.short_address),
            PibAttribute::MacPanId => PibValue::PanId(self.pan_id),
            PibAttribute::MacExtendedAddress => PibValue::ExtendedAddress(self.ieee_address),
            PibAttribute::MacCoordShortAddress => PibValue::ShortAddress(self.association.coord_short_address),
            PibAttribute::MacAssociatedPanCoord => PibValue::Bool(self.association.associated_pan_coord),
            PibAttribute::MacRxOnWhenIdle => PibValue::Bool(self.rx_on_when_idle),
            PibAttribute::MacAssociationPermit => PibValue::Bool(self.association.permit),
            PibAttribute::MacAutoRequest => PibValue::Bool(self.auto_request),
            PibAttribute::MacDsn => PibValue::U8(self.dsn),
            PibAttribute::PhyCurrentChannel => PibValue::U8(self.channel),
            PibAttribute::PhyTransmitPower => PibValue::I8(self.tx_power),
            PibAttribute::PhyChannelsSupported => PibValue::U32(ChannelMask::ALL_2_4GHZ.0),
            PibAttribute::MacPromiscuousMode => PibValue::Bool(self.promiscuous),
            PibAttribute::MacBeaconPayload => PibValue::Payload(self.beacon_payload.clone()),
            // The attributes the mock does not keep read as 0.
            PibAttribute::MacCoordExtendedAddress
            | PibAttribute::MacBeaconOrder
            | PibAttribute::MacSuperframeOrder
            | PibAttribute::MacBeaconPayloadLength
            | PibAttribute::MacMaxCsmaBackoffs
            | PibAttribute::MacMinBe
            | PibAttribute::MacMaxBe
            | PibAttribute::MacMaxFrameRetries
            | PibAttribute::MacMaxFrameTotalWaitTime
            | PibAttribute::MacResponseWaitTime
            | PibAttribute::MacBsn
            | PibAttribute::MacTransactionPersistenceTime
            | PibAttribute::PhyCcaMode
            | PibAttribute::PhyCurrentPage => PibValue::U8(0),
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
            self.short_address = ShortAddress(0xFFFF);
            self.pan_id = PanId(0xFFFF);
            self.association = Association { .. };
            self.channel = 11;
            self.rx_on_when_idle = false;
            self.auto_request = true;
            self.dsn = 0;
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
    fn mlme_set(&mut self, attr: PibAttribute, value: PibValue) -> impl Future<Output = Result<(), MacError>> {
        future::ready(self.set_attribute(attr, value))
    }

    #[inline]
    fn mlme_start(&mut self, req: MlmeStartRequest) -> impl Future<Output = Result<(), MacError>> {
        self.pan_id = req.pan_id;
        self.channel = req.channel;
        future::ready(Ok(()))
    }

    #[inline]
    fn rx_retransmissions_rejected(&self) -> Option<u32> { self.rx_retransmissions_rejected }

    #[inline]
    fn set_indirect_data_pending(&mut self, child: MacAddress, pending: bool) -> Result<(), MacError> {
        self.indirect_pending_history.push((child, pending)).or(Err(MacError::TransactionOverflow))
    }

    #[cfg(feature = "timed-tx")]
    #[inline]
    fn take_gp_reply_outcome(&mut self) -> Option<gp_reply::Outcome> { self.gp_reply.outcome.take() }

    #[cfg(feature = "timed-tx")]
    #[inline]
    fn timed_tx_supported(&self) -> bool { self.timed_tx.is_some() }

    #[cfg(feature = "timed-tx")]
    #[inline]
    fn transmit_raw_at(&mut self, frame: &[u8], at_us: u32) -> impl Future<Output = Result<(), MacError>> {
        future::ready(self.transmit_at(frame, at_us))
    }
}

// The mock MAC overrides all parent-side primitives (beacon response,
// association response, orphan response, Frame Pending, indirect delivery and
// MAC command events), so it can back a router/parent role in host tests.
impl ParentMacDriver for MockMac {}
impl SealedParent for MockMac {}

/// Append `item` to `queue`; a full queue drops it.
fn push_or_drop<T, const N: usize>(queue: &mut Vec<T, N>, item: T) { queue.push(item).unwrap_or_else(drop); }
