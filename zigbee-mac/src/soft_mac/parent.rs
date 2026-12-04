//! Parent (router) role of [`Core`].
//!
//! Everything in this module is reachable only from a
//! `SoftMacCore<P, Parent<..>, RX>`, so an end-device image never links it.
//!
//! Model (shared with the Telink parent backend):
//!
//! * received Beacon Request, Association Request, Data Request and Orphan
//!   Notification commands are strictly parsed
//!   ([`crate::frames::parse_parent_command`]) and queued as
//!   [`MacCommandEvent`]s; a queued Data Request ends the current receive so
//!   the runtime services the child poll at once;
//! * MLME-ASSOCIATE.response is an indirect transaction keyed by the child's
//!   EUI-64 and kept for `macTransactionPersistenceTime`; the extended-source
//!   Data Request that retrieves it triggers the acknowledged Association
//!   Response, reported as [`MacCommandEvent::AssociationResponseDelivery`];
//! * Frame Pending in the ACK to a Data Request comes from
//!   [`MacDriver::set_indirect_data_pending`](crate::MacDriver::set_indirect_data_pending)
//!   and the association queue — in the PHY's hardware/ISR table when
//!   `hardware_auto_ack` is set ([`RadioPhy::set_ack_frame_pending`]),
//!   otherwise as the `frame_pending` argument of the software
//!   [`RadioPhy::send_ack`] fallback.

#[cfg(feature = "rx-retransmission-filter")]
use super::RxRetransmissions;
use super::{Core, MAX_RX_FRAMES, MacRole, Want, map_build_error, phy_error};
use crate::{
    AssociationStatus,
    MacCommandEvent,
    MacError,
    McpsDataConfirm,
    McpsDataRequest,
    MlmeAssociateResponse,
    MlmeAssociateResponseDelivery,
    MlmeBeaconResponse,
    MlmeDataRequestIndication,
    MlmeOrphanResponse,
    MlmeStartRequest,
    ParentMacDriver,
    PhyError,
    PlatformServices,
    RadioPhy,
    frames::{
        build_association_response,
        build_coordinator_realignment_orphan_response,
        build_nonbeacon_beacon,
        parse_parent_command,
    },
    pib::BASE_SUPERFRAME_DURATION_US,
    sealed,
    validate_parent_start,
};
use core::{future::Future, mem};
use zigbee_types::{IeeeAddress, MacAddress, PanId, ShortAddress};

/// Router/parent role state of a [`Core`].
///
/// * `EVENTS` — queued MAC command events awaiting the runtime;
/// * `ASSOC` — concurrent Association Response transactions;
/// * `PENDING` — software Frame Pending table (children with queued indirect
///   NWK data). Unused by hardware auto-ACK PHYs, which keep their own table.
pub struct Parent<const EVENTS: usize = 8, const ASSOC: usize = 8, const PENDING: usize = 8> {
    /// The queued Association Response transactions.
    associations:    heapless::Vec<PendingAssociation, ASSOC>,
    /// Command events dropped because the event queue was full.
    dropped_events:  u16,
    /// The MAC command events awaiting the runtime.
    events:          heapless::Deque<MacCommandEvent, EVENTS>,
    /// The software Frame Pending table.
    pending:         heapless::Vec<MacAddress, PENDING>,
    /// The retransmission filter's senders.
    #[cfg(feature = "rx-retransmission-filter")]
    retransmissions: RxRetransmissions,
    /// A Data Request was queued: the current receive ends early.
    service_request: bool,
}

/// A queued MLME-ASSOCIATE.response transaction.
struct PendingAssociation {
    /// When `macTransactionPersistenceTime` runs out.
    expires_at_us: u32,
    /// The response to deliver.
    response:      MlmeAssociateResponse,
}

impl<P: RadioPhy + PlatformServices, const EVENTS: usize, const ASSOC: usize, const PENDING: usize, const RX: usize>
    Core<P, Parent<EVENTS, ASSOC, PENDING>, RX>
{
    /// MLME-ASSOCIATE.response: queue an indirect Association Response for
    /// the child's next extended-source Data Request.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] without a PAN or for a response that
    /// cannot be built; [`MacError::TransactionOverflow`] when the
    /// transaction queue or the PHY's Frame Pending table is full.
    #[inline]
    pub fn associate_response(&mut self, response: MlmeAssociateResponse) -> Result<(), MacError> {
        let pan_id = self.pib.pan_id();
        if pan_id == PanId::BROADCAST {
            return Err(MacError::InvalidParameter);
        }
        // Validate the eventual wire frame now.
        build_association_response(self.pib.dsn(), pan_id, &self.pib.extended_address(), &response)
            .map_err(map_build_error)?;

        let child = response.device_address;
        let expires_at_us = self
            .monotonic_micros()
            .wrapping_add(u32::from(self.pib.transaction_persistence_time()).strict_mul(BASE_SUPERFRAME_DURATION_US));
        let existing = self.role.associations.iter().position(|entry| entry.response.device_address == child);
        if existing.is_none() && self.role.associations.is_full() {
            return Err(MacError::TransactionOverflow);
        }
        self.set_hardware_frame_pending(&MacAddress::Extended(pan_id, child), true)?;
        let entry = PendingAssociation { expires_at_us, response };
        match existing.and_then(|index| self.role.associations.get_mut(index)) {
            Some(slot) => *slot = entry,
            None => self.role.associations.push(entry).unwrap_or_else(drop),
        }
        Ok(())
    }

    /// Transmit an on-demand beacon in reply to a Beacon Request.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] or [`MacError::FrameTooLong`] for a
    /// beacon that cannot be built; the transmit error.
    #[inline]
    pub async fn beacon_response(&mut self, response: MlmeBeaconResponse) -> Result<(), MacError> {
        let source = if self.pib.short_address().get() < 0xFFF8 {
            MacAddress::Short(self.pib.pan_id(), self.pib.short_address())
        } else {
            MacAddress::Extended(self.pib.pan_id(), self.pib.extended_address())
        };
        let frame = build_nonbeacon_beacon(
            self.pib.next_bsn(),
            &source,
            response.pan_coordinator,
            response.association_permit,
            &response.pending_short_addresses,
            &response.pending_extended_addresses,
            response.beacon_payload.as_slice(),
        )
        .map_err(map_build_error)?;
        self.transmit(&frame, false).await.map(|_| ())
    }

    /// Clear Frame Pending for `child`'s Association Response.
    fn clear_association_frame_pending(&mut self, child: IeeeAddress) {
        let address = MacAddress::Extended(self.pib.pan_id(), child);
        // The entry goes away with the transaction; a PHY that fails to
        // clear it answers one more poll with Frame Pending.
        self.set_hardware_frame_pending(&address, false).unwrap_or_else(drop);
    }

    /// Next MAC command event, listening up to `timeout_us` for one.
    ///
    /// Expired Association Response transactions and deliveries come first.
    /// Data frames heard while listening are retained for
    /// `mcps_data_indication`. A zero timeout never starts the receiver.
    ///
    /// # Errors
    ///
    /// [`MacError::NoData`] when no event came; a receive error.
    #[inline]
    pub async fn command_event(&mut self, timeout_us: u32) -> Result<MacCommandEvent, MacError> {
        let started_at = self.phy.monotonic_micros();
        for _ in 0..MAX_RX_FRAMES {
            if let Some(event) = self.next_command_event().await {
                return Ok(event);
            }
            let elapsed = self.phy.monotonic_micros().wrapping_sub(started_at);
            let remaining = timeout_us.saturating_sub(elapsed);
            if remaining == 0 || self.listen(remaining, Want::Retained, None).await?.is_none() {
                break;
            }
        }
        Err(MacError::NoData)
    }

    /// Command events dropped because the event queue was full.
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn dropped_command_events(&self) -> u16 { self.role.dropped_events }

    /// End `child`'s Association Response transaction with `result`.
    fn finish_association_delivery(&mut self, child: IeeeAddress, result: Result<(), MacError>) -> MacCommandEvent {
        let index = self.role.associations.iter().position(|entry| entry.response.device_address == child);
        let response = index.map_or(
            MlmeAssociateResponse {
                device_address: child,
                short_address:  ShortAddress::BROADCAST,
                status:         AssociationStatus::PanAccessDenied,
            },
            |found| self.role.associations.swap_remove(found).response,
        );
        self.clear_association_frame_pending(child);
        delivery(&response, result)
    }

    /// Transmit NWK indirect data to a child that has just polled.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] for a request that is not indirect or
    /// not to a unicast child on our PAN; the errors of
    /// [`Core::transmit_data`].
    #[inline]
    pub fn indirect_data<'core>(
        &'core mut self,
        request: &McpsDataRequest<'_>,
    ) -> impl Future<Output = Result<McpsDataConfirm, MacError>> + use<'core, P, EVENTS, ASSOC, PENDING, RX> {
        let frame = if !request.tx_options.indirect
            || request.dst_address.pan_id() != self.pib.pan_id()
            || !is_unicast(&request.dst_address)
        {
            Err(MacError::InvalidParameter)
        } else {
            // The child is awake right after its Data Request: send directly.
            let mut tx_options = request.tx_options;
            tx_options.indirect = false;
            self.data_frame(&McpsDataRequest { tx_options, ..*request })
        };
        self.send_data(frame, request.msdu_handle)
    }

    /// The next queued event: an expired association transaction, or a
    /// command, with a Data Request for an Association Response answered by
    /// it.
    async fn next_command_event(&mut self) -> Option<MacCommandEvent> {
        let now_us = self.monotonic_micros();
        if let Some(index) =
            self.role.associations.iter().position(|entry| deadline_reached(now_us, entry.expires_at_us))
        {
            let entry = self.role.associations.swap_remove(index);
            self.clear_association_frame_pending(entry.response.device_address);
            return Some(delivery(&entry.response, Err(MacError::TransactionExpired)));
        }

        let Some(event) = self.role.events.pop_front() else {
            self.role.service_request = false;
            return None;
        };
        let indication = match event {
            MacCommandEvent::DataRequest(indication) => indication,
            other @ (MacCommandEvent::AssociationRequest(_)
            | MacCommandEvent::AssociationResponseDelivery(_)
            | MacCommandEvent::BeaconRequest(_)
            | MacCommandEvent::OrphanNotification(_)) => return Some(other),
        };
        match indication.source_address {
            // Its ACK told the device nothing is pending, so it is no longer
            // listening: the Association Response (queued after that ACK)
            // stays armed for the next poll.
            MacAddress::Extended(_, _) if indication.acked_without_frame_pending => {
                Some(MacCommandEvent::DataRequest(indication))
            },
            MacAddress::Extended(_, child) => {
                let Some(response) = self
                    .role
                    .associations
                    .iter()
                    .find(|entry| entry.response.device_address == child)
                    .map(|entry| entry.response.clone())
                else {
                    return Some(MacCommandEvent::DataRequest(indication));
                };
                // A failed attempt keeps the transaction queued, so a later
                // poll can retry it until macTransactionPersistenceTime.
                match self.transmit_association_response(&response).await {
                    Ok(()) => Some(self.finish_association_delivery(child, Ok(()))),
                    Err(error @ (MacError::FrameTooLong | MacError::InvalidParameter)) => {
                        Some(self.finish_association_delivery(child, Err(error)))
                    },
                    Err(_) => Some(MacCommandEvent::DataRequest(indication)),
                }
            },
            MacAddress::Short(_, short_address) => {
                // The child already uses its new address, so the response
                // reached it even if its ACK was lost: confirm the delivery
                // first and keep the poll for NWK indirect service.
                let Some(child) = self
                    .role
                    .associations
                    .iter()
                    .find(|entry| {
                        entry.response.status == AssociationStatus::Success
                            && entry.response.short_address == short_address
                    })
                    .map(|entry| entry.response.device_address)
                else {
                    return Some(MacCommandEvent::DataRequest(indication));
                };
                // The poll was just taken from this queue, so it has room.
                self.role.events.push_front(MacCommandEvent::DataRequest(indication)).unwrap_or_else(drop);
                self.role.service_request = true;
                Some(self.finish_association_delivery(child, Ok(())))
            },
            _ => Some(MacCommandEvent::DataRequest(indication)),
        }
    }

    /// Reply to an orphan child with a Coordinator Realignment command.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] or [`MacError::FrameTooLong`] for a
    /// realignment that cannot be built; the transmit error.
    #[inline]
    pub async fn orphan_response(&mut self, response: MlmeOrphanResponse) -> Result<(), MacError> {
        // R22 §3.6.1.4.3.2: a device that is not our child terminates the
        // procedure without any transmission.
        if !response.associated_member {
            return Ok(());
        }
        let frame = build_coordinator_realignment_orphan_response(
            self.pib.next_dsn(),
            self.pib.pan_id(),
            self.pib.short_address(),
            &self.pib.extended_address(),
            self.pib.current_channel(),
            &response.orphan_address,
            response.short_address,
        )
        .map_err(map_build_error)?;
        self.transmit(&frame, true).await.map(|_| ())
    }

    /// Arm or clear Frame Pending for a child with queued indirect data.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] for a child that is not a unicast
    /// address on our PAN; [`MacError::TransactionOverflow`] when the Frame
    /// Pending table is full.
    #[inline]
    pub fn set_frame_pending(&mut self, child: MacAddress, pending: bool) -> Result<(), MacError> {
        let pan_id = self.pib.pan_id();
        if child.pan_id() != pan_id || pan_id == PanId::BROADCAST || !is_unicast(&child) {
            return Err(MacError::InvalidParameter);
        }
        if self.phy.capabilities().hardware_auto_ack {
            return self.set_hardware_frame_pending(&child, pending);
        }
        let table = &mut self.role.pending;
        match (table.iter().position(|entry| *entry == child), pending) {
            (None, true) => table.push(child).or(Err(MacError::TransactionOverflow)),
            (Some(index), false) => {
                table.swap_remove(index);
                Ok(())
            },
            (Some(_), true) | (None, false) => Ok(()),
        }
    }

    /// Arm or clear Frame Pending for `address` in a PHY that acknowledges
    /// in hardware; nothing for a software-ACK PHY.
    fn set_hardware_frame_pending(&mut self, address: &MacAddress, pending: bool) -> Result<(), MacError> {
        if !self.phy.capabilities().hardware_auto_ack {
            return Ok(());
        }
        self.phy.set_ack_frame_pending(address, pending).map_err(|error| {
            if matches!(error, PhyError::Hardware) { MacError::TransactionOverflow } else { phy_error(error) }
        })
    }

    /// MLME-START for a Zigbee non-beacon router.
    ///
    /// # Errors
    ///
    /// The errors of the parent start validation; the PHY's error, mapped.
    #[inline]
    pub fn start(&mut self, request: &MlmeStartRequest) -> Result<(), MacError> {
        validate_parent_start(request, self.pib.short_address())?;
        self.set_channel(request.channel)?;
        self.set_addresses(request.pan_id, self.pib.short_address())?;
        self.pib.set_rx_on_when_idle(true);
        self.phy.set_rx_on_when_idle(true);
        Ok(())
    }

    /// Transmit the acknowledged Association Response `response`.
    async fn transmit_association_response(&mut self, response: &MlmeAssociateResponse) -> Result<(), MacError> {
        let frame =
            build_association_response(self.pib.next_dsn(), self.pib.pan_id(), &self.pib.extended_address(), response)
                .map_err(map_build_error)?;
        self.transmit(&frame, true).await.map(|_| ())
    }
}

impl<const EVENTS: usize, const ASSOC: usize, const PENDING: usize> Parent<EVENTS, ASSOC, PENDING> {
    /// The retransmission filter, for the tests.
    #[cfg(all(test, feature = "rx-retransmission-filter"))]
    pub(super) const fn retransmissions(&self) -> &RxRetransmissions { &self.retransmissions }
}

impl<const EVENTS: usize, const ASSOC: usize, const PENDING: usize> MacRole for Parent<EVENTS, ASSOC, PENDING> {
    const PARENT: bool = true;

    #[inline]
    fn associate_response<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        response: MlmeAssociateResponse,
    ) -> Result<(), MacError>
    where
        P: RadioPhy + PlatformServices,
    {
        core.associate_response(response)
    }

    #[inline]
    fn beacon_response<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        response: MlmeBeaconResponse,
    ) -> impl Future<Output = Result<(), MacError>>
    where
        P: RadioPhy + PlatformServices,
    {
        core.beacon_response(response)
    }

    #[inline]
    fn clear_role(&mut self) {
        self.events.clear();
        self.associations.clear();
        self.pending.clear();
        self.service_request = false;
        #[cfg(feature = "rx-retransmission-filter")]
        self.retransmissions.forget();
    }

    #[inline]
    fn command_event<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        timeout_us: u32,
    ) -> impl Future<Output = Result<MacCommandEvent, MacError>>
    where
        P: RadioPhy + PlatformServices,
    {
        core.command_event(timeout_us)
    }

    #[inline]
    fn frame_pending_for(&self, source: &MacAddress) -> bool {
        self.pending.contains(source)
            || matches!(*source, MacAddress::Extended(_, address)
                if self.associations.iter().any(|entry| entry.response.device_address == address))
    }

    #[inline]
    fn indirect_data<'core, P, const RX: usize>(
        core: &'core mut Core<P, Self, RX>,
        request: &McpsDataRequest<'_>,
    ) -> impl Future<Output = Result<McpsDataConfirm, MacError>> + use<'core, P, RX, EVENTS, ASSOC, PENDING>
    where
        P: RadioPhy + PlatformServices,
    {
        core.indirect_data(request)
    }

    #[inline]
    fn new_role() -> Self {
        Self {
            associations: heapless::Vec::new(),
            dropped_events: 0,
            events: heapless::Deque::new(),
            pending: heapless::Vec::new(),
            #[cfg(feature = "rx-retransmission-filter")]
            retransmissions: RxRetransmissions::new(),
            service_request: false,
        }
    }

    #[inline]
    fn orphan_response<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        response: MlmeOrphanResponse,
    ) -> impl Future<Output = Result<(), MacError>>
    where
        P: RadioPhy + PlatformServices,
    {
        core.orphan_response(response)
    }

    #[inline]
    fn queue_command(
        &mut self,
        data: &[u8],
        lqi: u8,
        acked_without_frame_pending: bool,
        ack_frame_pending: Option<bool>,
    ) {
        let (event, data_request) = match parse_parent_command(data, lqi) {
            Some(MacCommandEvent::DataRequest(indication)) => (
                MacCommandEvent::DataRequest(MlmeDataRequestIndication {
                    ack_frame_pending,
                    acked_without_frame_pending,
                    ..indication
                }),
                true,
            ),
            Some(
                other @ (MacCommandEvent::AssociationRequest(_)
                | MacCommandEvent::AssociationResponseDelivery(_)
                | MacCommandEvent::BeaconRequest(_)
                | MacCommandEvent::OrphanNotification(_)),
            ) => (other, false),
            None => return,
        };
        if self.events.push_back(event).is_err() {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return;
        }
        self.service_request |= data_request;
    }

    #[cfg(feature = "rx-retransmission-filter")]
    #[inline]
    fn repeated_frame(&mut self, source: &MacAddress, sequence: u8, now_us: u32) -> bool {
        self.retransmissions.repeated(source, sequence, now_us)
    }

    #[cfg(feature = "rx-retransmission-filter")]
    #[inline]
    fn retransmissions_rejected(&self) -> Option<u32> { Some(self.retransmissions.rejected) }

    #[cfg(not(feature = "rx-retransmission-filter"))]
    #[inline]
    fn retransmissions_rejected(&self) -> Option<u32> { None }

    #[inline]
    fn set_frame_pending<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        child: MacAddress,
        pending: bool,
    ) -> Result<(), MacError>
    where
        P: RadioPhy + PlatformServices,
    {
        core.set_frame_pending(child, pending)
    }

    #[inline]
    fn start<P, const RX: usize>(core: &mut Core<P, Self, RX>, request: &MlmeStartRequest) -> Result<(), MacError>
    where
        P: RadioPhy + PlatformServices,
    {
        core.start(request)
    }

    #[inline]
    fn take_service_request(&mut self) -> bool { mem::take(&mut self.service_request) }
}

impl<P: RadioPhy + PlatformServices, const EVENTS: usize, const ASSOC: usize, const PENDING: usize, const RX: usize>
    ParentMacDriver for Core<P, Parent<EVENTS, ASSOC, PENDING>, RX>
{
}

impl<const EVENTS: usize, const ASSOC: usize, const PENDING: usize> sealed::Role for Parent<EVENTS, ASSOC, PENDING> {}

impl<P: RadioPhy + PlatformServices, const EVENTS: usize, const ASSOC: usize, const PENDING: usize, const RX: usize>
    sealed::SealedParent for Core<P, Parent<EVENTS, ASSOC, PENDING>, RX>
{
}

/// Whether `deadline_us` has passed at `now_us` (wrapping time).
const fn deadline_reached(now_us: u32, deadline_us: u32) -> bool { now_us.wrapping_sub(deadline_us).cast_signed() >= 0 }

/// The delivery event of `response`'s transaction.
const fn delivery(response: &MlmeAssociateResponse, result: Result<(), MacError>) -> MacCommandEvent {
    MacCommandEvent::AssociationResponseDelivery(MlmeAssociateResponseDelivery {
        device_address: response.device_address,
        result,
        short_address: response.short_address,
        status: response.status,
    })
}

/// Whether `address` is a single device (no broadcast or reserved address).
const fn is_unicast(address: &MacAddress) -> bool {
    match *address {
        MacAddress::Short(_, short) => short.get() < 0xFFF8,
        MacAddress::Extended(_, extended) => u64::from_le_bytes(extended) != u64::MAX,
        _ => false,
    }
}
