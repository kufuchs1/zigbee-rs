//! Transmit side of APS fragmentation (Zigbee PRO R22 §2.2.8.4.5.1).
//!
//! One fragmented transaction is in flight at a time. Its blocks share one
//! APS counter; the first carries the total block count, later ones their
//! block number. Blocks are sent a transmission window
//! (`apsMaxWindowSize` blocks) at a time, separated by `apsInterframeDelay`.
//! The receiver acknowledges a window with an ACK whose bitfield names the
//! blocks it holds:
//!
//! - an ACK that acknowledges at least one new block resets the retry counter;
//!   once the window is complete it advances by `apsMaxWindowSize` and the next
//!   window is sent, otherwise the lowest unacknowledged block is resent;
//! - when `apscAckWaitDuration` expires the lowest unacknowledged block is
//!   resent and the retry counter incremented; at `apscMaxFrameRetries` the
//!   transaction fails with `NO_ACK`;
//! - when every block is acknowledged the transaction succeeds.
//!
//! The final result is reported by [`ApsLayer::take_fragmented_tx_confirm`].
//! An APS-secured transaction secures every block independently with a fresh
//! frame counter (R22 §4.4.1.1) and is only advanced by an APS-secured ACK.

use crate::{
    APS_ACK_WAIT_DURATION_US,
    ApsLayer,
    ApsStatus,
    apsde::{self, nwk_status_to_aps},
    fragment::{APS_MAX_FRAGMENT_BLOCKS, APS_MAX_FRAGMENTED_ASDU, clamp_window_size},
    frames::{
        ApsDeliveryMode,
        ApsExtendedHeader,
        ApsFrameControl,
        ApsFrameType,
        ApsHeader,
        FRAG_FIRST,
        FRAG_SUBSEQUENT,
    },
    security::{ApsKeyOrigin, ApsSecurityHeader},
    zeroize,
};
use zigbee_mac::MacDriver;
use zigbee_types::{IeeeAddress, ShortAddress};

/// ASDU octets per block of an unsecured fragmented transaction.
///
/// Header of a fragment: frame control, endpoints, cluster, profile, counter
/// and the two-octet extended header (10 octets) — 74 octets of APS frame,
/// which fits a NWK-secured unicast with room for NWK source-route and IEEE
/// address fields.
pub const APS_FRAGMENT_BLOCK_SIZE: usize = 64;
/// ASDU octets per block when each block also carries APS security
/// (14-octet auxiliary header with extended nonce + 4-octet MIC).
pub const APS_SECURED_FRAGMENT_BLOCK_SIZE: usize = 48;

/// One block of the transaction ready for the NWK data service: the NWK
/// destination, whether the NWK key secures it, its radius and the APS frame.
type DueFragment = (ShortAddress, bool, u8, heapless::Vec<u8, 128>);

/// APS security of a fragmented transaction.
#[derive(Debug, Clone, Copy)]
struct FragmentTxSecurity {
    /// The link key that secures every block.
    origin:   ApsKeyOrigin,
    /// This device's IEEE address, the extended nonce source of every block.
    src_ieee: IeeeAddress,
}

/// State of the outgoing fragmented transaction.
pub struct FragmentTxSession {
    /// Bit *n* = block *n* acknowledged.
    acked:            u16,
    /// ASDU octets per block.
    block_size:       u8,
    /// Cluster identifier of every block.
    cluster_id:       u16,
    /// The confirm reported when the transaction ends.
    confirm:          apsde::DataConfirm,
    /// NWK destination.
    dst:              ShortAddress,
    /// Destination endpoint of every block.
    dst_endpoint:     u8,
    /// Bit *n* = block *n* must be (re)sent.
    due:              u16,
    /// Length of the ASDU.
    len:              u16,
    /// `apscMaxFrameRetries` of the transaction.
    max_retries:      u8,
    /// The ASDU.
    payload:          [u8; APS_MAX_FRAGMENTED_ASDU],
    /// Profile identifier of every block.
    profile_id:       u16,
    /// NWK radius of every block.
    radius:           u8,
    /// Acknowledgement timeouts of the current window so far.
    retries:          u8,
    /// APS security of every block, `None` for an unsecured transaction.
    security:         Option<FragmentTxSecurity>,
    /// Source endpoint of every block.
    src_endpoint:     u8,
    /// Number of blocks.
    total:            u8,
    /// Whether the NWK key secures every block.
    use_nwk_key:      bool,
    /// Waiting for an acknowledgement since `waiting_since_us`.
    waiting:          bool,
    /// Monotonic time the acknowledgement wait started.
    waiting_since_us: u32,
    /// `apsMaxWindowSize` of the transaction.
    window_size:      u8,
    /// First block of the current transmission window.
    window_start:     u8,
}

impl FragmentTxSession {
    /// Bits of every block of the transaction.
    fn all_mask(&self) -> u16 {
        1_u16.checked_shl(u32::from(self.total)).map_or(u16::MAX, |first_unused| first_unused.wrapping_sub(1))
    }

    /// Apply a windowed acknowledgement. Returns whether any block was newly
    /// acknowledged.
    fn apply_ack(&mut self, window_start: u8, bitfield: u8) -> bool {
        if window_start != self.window_start {
            return false;
        }
        let mut newly = 0_u16;
        for bit in 0..self.window_size {
            let block = self.window_start.saturating_add(bit);
            if block >= self.total {
                break;
            }
            if bitfield & (1_u8 << bit) != 0 && self.acked & (1_u16 << block) == 0 {
                newly |= 1_u16 << block;
            }
        }
        if newly == 0 {
            return false;
        }
        self.acked |= newly;
        self.due &= !self.acked;
        self.retries = 0;
        self.waiting = false;
        let window = self.window_mask();
        let resend = if self.acked & window == window && self.window_end() < self.total {
            // Window complete: advance and send the whole next window.
            self.window_start = self.window_end();
            self.window_mask() & !self.acked
        } else {
            self.lowest_unacked_in_window().map_or(0, |block| 1_u16 << block)
        };
        self.due |= resend;
        true
    }

    /// The ASDU octets of `block`.
    const fn block(&self, block: u8) -> &[u8] {
        let size = usize::from(self.block_size);
        let start = usize::from(block).saturating_mul(size);
        let end = start.saturating_add(size).min(usize::from(self.len));
        self.payload.get(start..end).unwrap_or_default()
    }

    /// Whether every block is acknowledged.
    fn complete(&self) -> bool { self.acked == self.all_mask() }

    /// The APS header of `block`.
    const fn header(&self, block: u8) -> ApsHeader {
        ApsHeader {
            aps_counter:     self.confirm.aps_counter,
            cluster_id:      Some(self.cluster_id),
            dst_endpoint:    Some(self.dst_endpoint),
            extended_header: Some(ApsExtendedHeader {
                ack_bitfield:  None,
                block_number:  if block == 0 { self.total } else { block },
                fragmentation: if block == 0 { FRAG_FIRST } else { FRAG_SUBSEQUENT },
            }),
            frame_control:   ApsFrameControl::new()
                .with_ack_request(true)
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
                .with_extended_header(true)
                .with_frame_type(u8::from(ApsFrameType::Data))
                .with_security(self.security.is_some()),
            group_address:   None,
            profile_id:      Some(self.profile_id),
            src_endpoint:    Some(self.src_endpoint),
        }
    }

    /// The lowest block of the current window not acknowledged yet.
    fn lowest_unacked_in_window(&self) -> Option<u8> {
        (self.window_start..self.window_end()).find(|block| self.acked & (1_u16 << block) == 0)
    }

    /// End (exclusive) of the current transmission window.
    const fn window_end(&self) -> u8 { self.window_start.saturating_add(self.window_size).min(self.total) }

    /// Bits of the blocks of the current transmission window.
    fn window_mask(&self) -> u16 {
        (self.window_start..self.window_end()).fold(0_u16, |mask, block| mask | (1_u16 << block))
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the APS layer's services live in one module each (APSDE, APSME, fragmentation)"
)]
impl<M: MacDriver> ApsLayer<M> {
    /// Drop the transaction in flight and wipe its ASDU.
    fn drop_fragment_tx(&mut self) {
        if let Some(mut session) = self.fragment_tx.take() {
            zeroize(&mut session.payload);
        }
    }

    /// End the transaction in flight with `status`, reported by
    /// [`Self::take_fragmented_tx_confirm`].
    fn finish_fragment_tx(&mut self, status: ApsStatus) {
        if let Some(session) = self.fragment_tx.as_ref() {
            let mut confirm = session.confirm;
            confirm.status = status;
            log::debug!(
                "[APS frag] transaction counter={} to 0x{:04X} finished: {:?}",
                confirm.aps_counter,
                session.dst.get(),
                status
            );
            self.fragment_tx_confirm = Some(confirm);
        }
        self.drop_fragment_tx();
    }

    /// Whether a fragmented transaction is in flight.
    #[inline]
    #[must_use = "the transaction is only queried"]
    pub const fn fragmented_tx_active(&self) -> bool { self.fragment_tx.is_some() }

    /// Handle an incoming windowed acknowledgement. Returns whether it
    /// belonged to the fragmented transaction in flight.
    pub(crate) fn handle_fragment_ack(
        &mut self,
        src: ShortAddress,
        aps_counter: u8,
        ext: ApsExtendedHeader,
        aps_secured: bool,
    ) -> bool {
        let Some(session) = self.fragment_tx.as_mut() else {
            return false;
        };
        if session.dst != src || session.confirm.aps_counter != aps_counter {
            return false;
        }
        // An APS-secured transaction is only advanced by an ACK the partner
        // secured with the link key; anyone holding just the network key
        // could forge an unsecured one.
        if session.security.is_some() && !aps_secured {
            log::warn!("[APS frag] ignoring unsecured ACK for an APS-secured transaction");
            return true;
        }
        let Some(bitfield) = ext.ack_bitfield else {
            return true;
        };
        if session.apply_ack(ext.block_number, bitfield) && session.complete() {
            self.finish_fragment_tx(ApsStatus::Success);
        }
        true
    }

    /// Build the lowest due block and mark it sent. Starts the
    /// acknowledgement timer once no block of the window is left to send.
    pub(crate) fn next_due_fragment(&mut self) -> Option<DueFragment> {
        let in_flight = self.fragment_tx.as_ref()?;
        if in_flight.due == 0 {
            return None;
        }
        let block = u8::try_from(in_flight.due.trailing_zeros()).ok()?;
        let (dst, use_nwk_key, radius) = (in_flight.dst, in_flight.use_nwk_key, in_flight.radius);
        let mut header_buf = [0_u8; 16];
        let header_len = in_flight.header(block).serialize(&mut header_buf);
        let header = header_buf.get(..header_len)?;

        let built = match in_flight.security {
            None => Some(plain_fragment(header, in_flight.block(block))?),
            Some(security) => {
                let mut chunk = [0_u8; APS_SECURED_FRAGMENT_BLOCK_SIZE];
                let block_data = in_flight.block(block);
                let chunk_len = block_data.len();
                chunk.get_mut(..chunk_len)?.copy_from_slice(block_data);
                let secured = self.secure_fragment(header, chunk.get(..chunk_len)?, &security);
                zeroize(&mut chunk);
                secured
            },
        };
        let Some(frame) = built else {
            // No key or counter left: the transaction cannot continue.
            log::error!("[APS frag] cannot secure block {block}; aborting");
            self.finish_fragment_tx(ApsStatus::SecurityFail);
            return None;
        };

        let now = self.nwk.mac().monotonic_micros();
        let sent = self.fragment_tx.as_mut()?;
        sent.due &= !(1_u16 << block);
        if sent.due == 0 {
            sent.waiting = true;
            sent.waiting_since_us = now;
        }
        Some((dst, use_nwk_key, radius, frame))
    }

    /// Run the acknowledgement timer of the fragmented transaction.
    pub(crate) fn poll_fragment_tx_timeout(&mut self) {
        let now = self.nwk.mac().monotonic_micros();
        let Some(session) = self.fragment_tx.as_mut() else {
            return;
        };
        if !session.waiting || now.wrapping_sub(session.waiting_since_us) < APS_ACK_WAIT_DURATION_US {
            return;
        }
        if session.retries >= session.max_retries {
            log::warn!(
                "[APS frag] no acknowledgement for counter={} after {} retries",
                session.confirm.aps_counter,
                session.retries
            );
            self.finish_fragment_tx(ApsStatus::NoAck);
            return;
        }
        session.retries = session.retries.saturating_add(1);
        session.waiting = false;
        if let Some(block) = session.lowest_unacked_in_window() {
            session.due |= 1_u16 << block;
        }
    }

    /// Secure `chunk` behind the APS header `header` with the link key of
    /// `security` and a fresh frame counter, `None` when the key or the
    /// counters are gone.
    fn secure_fragment(
        &mut self,
        header: &[u8],
        chunk: &[u8],
        security: &FragmentTxSecurity,
    ) -> Option<heapless::Vec<u8, 128>> {
        let mut key = self.security.key_for_origin(&security.origin)?;
        let frame = self.next_frame_counter_for(&security.origin).and_then(|frame_counter| {
            let sec_hdr = ApsSecurityHeader {
                security_control: ApsSecurityHeader::APS_DEFAULT_EXT_NONCE,
                frame_counter,
                source_address: Some(security.src_ieee),
                key_seq_number: None,
            };
            self.assemble_secured_frame(header, chunk, &key, &sec_hdr)
        });
        zeroize(&mut key);
        frame
    }

    /// Send every due block, `apsInterframeDelay` apart.
    async fn send_due_fragments(&mut self) {
        while self.fragment_tx.as_ref().is_some_and(|session| session.due != 0) {
            let delay_us = u32::from(self.aib.aps_interframe_delay).saturating_mul(1000);
            self.nwk.mac_mut().delay_micros(delay_us).await;
            let Some((dst, use_nwk_key, radius, frame)) = self.next_due_fragment() else {
                break;
            };
            // Every block is acknowledged (its window's APS ACK): it may wait
            // in the NWK retry queue.
            if let Err(error) = self.nwk.nlde_data_request_retrying(dst, radius, &frame, use_nwk_key, true).await {
                // A lost block is recovered by the acknowledgement timer.
                log::debug!("[APS frag] block to 0x{:04X} not sent: {error:?}", dst.get());
            }
        }
    }

    /// Drive the fragmented transaction: run its acknowledgement timer and
    /// send due blocks `apsInterframeDelay` apart.
    ///
    /// Call after processing received frames and from periodic maintenance.
    /// [`Self::age_ack_table`] performs the same work without the
    /// inter-frame delay, returning the blocks for the caller to send.
    #[inline]
    pub async fn service_fragment_tx(&mut self) {
        self.poll_fragment_tx_timeout();
        self.send_due_fragments().await;
    }

    /// Start a fragmented APSDE-DATA transaction (R22 §2.2.8.4.5.1) and send
    /// its first transmission window.
    ///
    /// Fragmentation is defined for acknowledged unicast only; anything else
    /// — and an ASDU beyond [`APS_MAX_FRAGMENTED_ASDU`] — is refused with
    /// `ASDU_TOO_LONG`. While a transaction is in flight a second one is
    /// refused with `INSUFFICIENT_SPACE`.
    ///
    /// `Ok` means the transaction was accepted and its first window handed to
    /// the NWK layer; the delivery result is reported later by
    /// [`Self::take_fragmented_tx_confirm`].
    pub(crate) async fn start_fragmented_tx(
        &mut self,
        req: &apsde::DataRequest<'_>,
        nwk_dst: ShortAddress,
        delivery_mode: ApsDeliveryMode,
        radius: u8,
    ) -> Result<apsde::DataConfirm, ApsStatus> {
        if delivery_mode != ApsDeliveryMode::Unicast
            || !req.tx_options.ack_request()
            || req.payload.len() > APS_MAX_FRAGMENTED_ASDU
        {
            return Err(ApsStatus::AsduTooLong);
        }
        if self.fragment_tx.is_some() {
            // The single fragmented-transmission slot is taken.
            return Err(ApsStatus::TableFull);
        }
        let security = if req.tx_options.security_enabled() {
            let dst_ieee = self.nwk.find_ieee_by_short(nwk_dst);
            let origin = self.aps_data_key_origin(dst_ieee.as_ref(), nwk_dst).ok_or(ApsStatus::SecurityFail)?;
            Some(FragmentTxSecurity { origin, src_ieee: self.nwk.nib().ieee_address })
        } else {
            None
        };
        let block_octets = if security.is_some() { APS_SECURED_FRAGMENT_BLOCK_SIZE } else { APS_FRAGMENT_BLOCK_SIZE };
        let block_count = req.payload.len().div_ceil(block_octets);
        if block_count > usize::from(APS_MAX_FRAGMENT_BLOCKS) || block_count < 2 {
            return Err(ApsStatus::AsduTooLong);
        }
        let (Ok(len), Ok(block_size), Ok(total)) =
            (u16::try_from(req.payload.len()), u8::try_from(block_octets), u8::try_from(block_count))
        else {
            return Err(ApsStatus::AsduTooLong);
        };

        let aps_counter = self.next_aps_counter();
        let mut payload = [0_u8; APS_MAX_FRAGMENTED_ASDU];
        payload.get_mut(..req.payload.len()).ok_or(ApsStatus::AsduTooLong)?.copy_from_slice(req.payload);
        let confirm = apsde::DataConfirm {
            status: ApsStatus::Success,
            dst_addr_mode: req.dst_addr_mode,
            dst_address: req.dst_address,
            dst_endpoint: req.dst_endpoint,
            src_endpoint: req.src_endpoint,
            aps_counter,
        };
        let mut session = FragmentTxSession {
            acked: 0,
            block_size,
            cluster_id: req.cluster_id,
            confirm,
            dst: nwk_dst,
            dst_endpoint: req.dst_endpoint,
            due: 0,
            len,
            max_retries: self.aib.aps_max_frame_retries,
            payload,
            profile_id: req.profile_id,
            radius,
            retries: 0,
            security,
            src_endpoint: req.src_endpoint,
            total,
            use_nwk_key: req.tx_options.use_nwk_key(),
            waiting: false,
            waiting_since_us: self.nwk.mac().monotonic_micros(),
            window_size: clamp_window_size(self.aib.aps_max_window_size),
            window_start: 0,
        };
        session.due = session.window_mask();
        self.fragment_tx = Some(session);
        self.fragment_tx_confirm = None;

        // The first block must reach the NWK layer, otherwise the request
        // fails synchronously like an unfragmented one.
        let Some((first_dst, first_use_nwk_key, first_radius, first_frame)) = self.next_due_fragment() else {
            self.drop_fragment_tx();
            return Err(ApsStatus::SecurityFail);
        };
        if let Err(error) =
            self.nwk.nlde_data_request_retrying(first_dst, first_radius, &first_frame, first_use_nwk_key, true).await
        {
            self.drop_fragment_tx();
            return Err(nwk_status_to_aps(error));
        }
        self.send_due_fragments().await;
        Ok(confirm)
    }
}

/// The unsecured APS frame of a block: `header` followed by `chunk`, `None`
/// when it does not fit a frame.
fn plain_fragment(header: &[u8], chunk: &[u8]) -> Option<heapless::Vec<u8, 128>> {
    let mut frame = heapless::Vec::<u8, 128>::new();
    frame.extend_from_slice(header).ok()?;
    frame.extend_from_slice(chunk).ok()?;
    Some(frame)
}

#[cfg(test)]
#[cfg(feature = "router")]
mod tests {
    use super::{
        APS_ACK_WAIT_DURATION_US,
        APS_MAX_FRAGMENTED_ASDU,
        ApsDeliveryMode,
        ApsExtendedHeader,
        ApsFrameControl,
        ApsFrameType,
        ApsHeader,
        ApsLayer,
        ApsSecurityHeader,
        ApsStatus,
        FRAG_FIRST,
        IeeeAddress,
        ShortAddress,
        apsde,
    };
    use crate::{
        ApsAddress,
        ApsAddressMode,
        ApsTxOptions,
        apsde::{ApsFrameBuffer, IncomingNwkSecurity},
        security::{ApsKeyType, ApsLinkKeyEntry},
    };
    use alloc::vec::Vec;
    use core::{
        array::from_fn,
        future::Future,
        pin::pin,
        slice::SliceIndex,
        task::{Context, Poll, Waker},
    };
    use zigbee_mac::{PlatformServices as _, mock};
    use zigbee_nwk::{
        DeviceType,
        NwkLayer,
        frames::NwkHeader,
        security::{self, NwkSecurityHeader},
    };
    use zigbee_types::PanId;

    const LOCAL_IEEE: IeeeAddress = [0x10; 8];
    const PEER_IEEE: IeeeAddress = [0x60; 8];
    const LOCAL: ShortAddress = ShortAddress::new(0x1111);
    const PEER: ShortAddress = ShortAddress::new(0x0000);
    const NETWORK_KEY: [u8; 16] = [0x31; 16];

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

    /// `global-aps-counter`: stand in for the coordinator's reservation.
    #[cfg(feature = "global-aps-counter")]
    fn reserve_counters(aps: &mut ApsLayer<mock::Mac>) {
        assert!(aps.security_mut().set_global_outgoing_counter(0, 0x1000), "the reservation is installed");
    }

    /// Without `global-aps-counter` every link key carries its own counters.
    #[cfg(not(feature = "global-aps-counter"))]
    const fn reserve_counters(_aps: &mut ApsLayer<mock::Mac>) {}

    fn node() -> ApsLayer<mock::Mac> {
        let mut nwk = NwkLayer::new(mock::Mac::new(LOCAL_IEEE), DeviceType::Router);
        nwk.set_joined(true);
        let nib = nwk.nib_mut();
        nib.pan_id = PanId::new(0x1234);
        nib.network_address = LOCAL;
        nib.parent_address = ShortAddress::COORDINATOR;
        nib.ieee_address = LOCAL_IEEE;
        nib.security_enabled = true;
        nib.outgoing_frame_counter_limit = 0x1000;
        nwk.security_mut().set_network_key(NETWORK_KEY, 0);
        let mut aps = ApsLayer::new(nwk);
        reserve_counters(&mut aps);
        aps
    }

    const fn options(security_enabled: bool, ack_request: bool) -> ApsTxOptions {
        ApsTxOptions::new()
            .with_security_enabled(security_enabled)
            .with_use_nwk_key(true)
            .with_ack_request(ack_request)
            .with_fragmentation_permitted(true)
    }

    const fn request(
        payload: &[u8],
        dst: ApsAddress,
        mode: ApsAddressMode,
        tx_options: ApsTxOptions,
    ) -> apsde::DataRequest<'_> {
        apsde::DataRequest {
            dst_addr_mode: mode,
            dst_address: dst,
            dst_endpoint: 1,
            profile_id: 0x0104,
            cluster_id: 0x0006,
            src_endpoint: 2,
            payload,
            tx_options,
            radius: 0,
            alias_src_addr: None,
            alias_seq: None,
        }
    }

    /// The APS frame (NWK payload) of one NWK-secured transmission, `None`
    /// when it is not NWK-secured or does not decrypt.
    fn aps_frame_of(bytes: &[u8]) -> Option<Vec<u8>> {
        let (header, header_len) = NwkHeader::parse(bytes)?;
        if !header.frame_control.security() {
            return None;
        }
        let (sec, sec_len) = NwkSecurityHeader::parse(bytes.get(header_len..)?)?;
        let aad_len = header_len.checked_add(sec_len)?;
        let mut aad = [0_u8; 64];
        aad.get_mut(..aad_len)?.copy_from_slice(bytes.get(..aad_len)?);
        let security_control = aad.get_mut(header_len)?;
        *security_control = (*security_control & !0x07) | 0x05;
        let plain = security::Context::new().decrypt(aad.get(..aad_len)?, bytes.get(aad_len..)?, &NETWORK_KEY, &sec)?;
        Some(plain.to_vec())
    }

    /// APS frames (NWK payloads) of every transmission so far, `None` when
    /// one of them is not a NWK-secured frame.
    fn sent_aps_frames(aps: &ApsLayer<mock::Mac>) -> Option<Vec<Vec<u8>>> {
        aps.nwk().mac().tx_history().iter().map(|record| aps_frame_of(record.payload.as_slice())).collect()
    }

    /// The octets `range` of the frame `index` of `frames`.
    fn octets<R>(frames: &[Vec<u8>], index: usize, range: R) -> Option<&[u8]>
    where
        R: SliceIndex<[u8], Output = [u8]>,
    {
        frames.get(index)?.get(range)
    }

    /// An unsecured windowed acknowledgement of the transaction `counter`,
    /// empty when it does not fit.
    fn ack_frame(counter: u8, window_start: u8, bitfield: u8) -> heapless::Vec<u8, 32> {
        let header = ApsHeader {
            aps_counter:     counter,
            cluster_id:      Some(0x0006),
            dst_endpoint:    Some(2),
            extended_header: Some(ApsExtendedHeader {
                ack_bitfield:  Some(bitfield),
                block_number:  window_start,
                fragmentation: FRAG_FIRST,
            }),
            frame_control:   ApsFrameControl::new()
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
                .with_extended_header(true)
                .with_frame_type(u8::from(ApsFrameType::Ack)),
            group_address:   None,
            profile_id:      Some(0x0104),
            src_endpoint:    Some(1),
        };
        let mut buf = [0_u8; 32];
        let len = header.serialize(&mut buf);
        buf.get(..len).and_then(|frame| heapless::Vec::from_slice(frame).ok()).unwrap_or_default()
    }

    fn receive(aps: &mut ApsLayer<mock::Mac>, frame: &[u8]) {
        let mut buf = ApsFrameBuffer::new();
        let indication = aps.process_incoming_aps_frame(
            frame,
            PEER,
            LOCAL,
            200,
            IncomingNwkSecurity::new(true, Some(PEER_IEEE)),
            &mut buf,
        );
        assert!(indication.is_none(), "an acknowledgement delivers no indication");
    }

    fn advance(aps: &mut ApsLayer<mock::Mac>, micros: u32) { block_on(aps.nwk_mut().mac_mut().delay_micros(micros)); }

    fn payload() -> [u8; 200] { from_fn(usize::truncate) }

    /// R22 §2.2.8.4.5.1 with window size 2 and 4 blocks: the window is sent,
    /// an ACK advances it, and the final ACK confirms SUCCESS.
    #[test]
    fn windows_advance_on_acknowledgement_and_complete_with_success() {
        let mut aps = node();
        aps.aib_mut().aps_max_window_size = 2;
        let data = payload();
        let confirm = assert_ok!(block_on(aps.apsde_data_request(&request(
            &data,
            ApsAddress::Short(PEER),
            ApsAddressMode::Short,
            options(false, true),
        ))));
        let counter = confirm.aps_counter;
        let first_window = assert_some!(sent_aps_frames(&aps));
        assert_eq!(first_window.len(), 2, "first window only");
        // Block 0: FC data|AR|ext, ..., counter, ext FC first, total 4.
        assert_eq!(octets(&first_window, 0, ..1), Some(&[0xC0][..]));
        assert_eq!(octets(&first_window, 0, 8..10), Some(&[0x01, 4][..]));
        assert_eq!(octets(&first_window, 0, 10..), data.get(..64));
        assert_eq!(octets(&first_window, 1, 8..10), Some(&[0x02, 1][..]));
        assert_eq!(octets(&first_window, 1, 10..), data.get(64..128));
        assert!(aps.has_pending_ack(), "the transaction awaits its acknowledgement");
        // Fragment windows are driven by the CPU, not by a parent poll.
        assert!(!aps.awaits_unicast_ack_only(), "the transaction is not a plain unicast");

        // A partial ACK (block 1 missing) resends block 1 only.
        receive(&mut aps, &ack_frame(counter, 0, 0b1111_1101));
        block_on(aps.service_fragment_tx());
        let after_partial_ack = assert_some!(sent_aps_frames(&aps));
        assert_eq!(after_partial_ack.len(), 3);
        assert_eq!(octets(&after_partial_ack, 2, 8..10), Some(&[0x02, 1][..]));

        // Window [0,1] complete → window [2,3] is sent.
        receive(&mut aps, &ack_frame(counter, 0, 0xFF));
        block_on(aps.service_fragment_tx());
        let second_window = assert_some!(sent_aps_frames(&aps));
        assert_eq!(second_window.len(), 5);
        assert_eq!(octets(&second_window, 3, 8..10), Some(&[0x02, 2][..]));
        assert_eq!(octets(&second_window, 4, 8..10), Some(&[0x02, 3][..]));
        assert_eq!(octets(&second_window, 4, 10..), data.get(192..));
        assert!(aps.take_fragmented_tx_confirm().is_none(), "the transaction is still in flight");

        // An ACK for the wrong window is ignored.
        receive(&mut aps, &ack_frame(counter, 0, 0xFF));
        assert!(aps.fragmented_tx_active(), "an ACK of a passed window changes nothing");
        receive(&mut aps, &ack_frame(counter, 2, 0xFF));
        let done = assert_some!(aps.take_fragmented_tx_confirm(), "transaction finished");
        assert_eq!(done.status, ApsStatus::Success);
        assert_eq!(done.aps_counter, counter);
        assert!(!aps.fragmented_tx_active(), "the transaction is over");
        assert!(!aps.has_pending_ack(), "no acknowledgement is awaited");
        assert!(!aps.awaits_unicast_ack_only(), "no unicast is awaited");
    }

    /// Without acknowledgements the lowest unacknowledged block is resent
    /// every `apscAckWaitDuration` until `apscMaxFrameRetries`, then `NO_ACK`.
    #[test]
    fn missing_acknowledgements_retry_then_fail_with_no_ack() {
        let mut aps = node();
        let data = payload();
        assert_ok!(block_on(aps.apsde_data_request(&request(
            &data,
            ApsAddress::Short(PEER),
            ApsAddressMode::Short,
            options(false, true),
        ))));
        assert_eq!(sent_aps_frames(&aps).map(|frames| frames.len()), Some(4), "window 8 covers all 4 blocks");

        let retries = aps.aib().aps_max_frame_retries;
        for attempt in 0..retries {
            advance(&mut aps, APS_ACK_WAIT_DURATION_US.saturating_sub(1));
            block_on(aps.service_fragment_tx());
            assert_eq!(sent_aps_frames(&aps).map(|frames| frames.len()), Some(4_usize.saturating_add(attempt.into())));
            advance(&mut aps, 1);
            // The runtime maintenance path (age_ack_table) emits the retry.
            let retransmissions = aps.age_ack_table();
            assert_eq!(retransmissions.len(), 1);
            let retry = assert_some!(retransmissions.first());
            assert_eq!(retry.dst_addr, PEER);
            assert_eq!(retry.frame.get(8..10), Some(&[0x01, 4][..]), "block 0 again");
            assert_ok!(block_on(aps.nwk_mut().nlde_data_request(PEER, 10, &retry.frame, true, true)));
        }
        advance(&mut aps, APS_ACK_WAIT_DURATION_US);
        assert!(aps.age_ack_table().is_empty(), "no retry is left");
        let done = assert_some!(aps.take_fragmented_tx_confirm(), "transaction failed");
        assert_eq!(done.status, ApsStatus::NoAck);
    }

    /// Fragmentation is only for acknowledged unicast (R22 §2.2.8.4.5).
    #[test]
    fn group_broadcast_and_unacknowledged_requests_are_too_long() {
        let mut aps = node();
        let data = payload();
        for (dst, mode, ack) in [
            (ApsAddress::Group(0x1234), ApsAddressMode::Group, false),
            (ApsAddress::Short(ShortAddress::new(0xFFFD)), ApsAddressMode::Short, false),
            (ApsAddress::Short(PEER), ApsAddressMode::Short, false),
        ] {
            assert_eq!(
                block_on(aps.apsde_data_request(&request(&data, dst, mode, options(false, ack)))).err(),
                Some(ApsStatus::AsduTooLong)
            );
        }
        let oversize = [0_u8; APS_MAX_FRAGMENTED_ASDU + 1];
        assert_eq!(
            block_on(aps.apsde_data_request(&request(
                &oversize,
                ApsAddress::Short(PEER),
                ApsAddressMode::Short,
                options(false, true),
            )))
            .err(),
            Some(ApsStatus::AsduTooLong)
        );
        assert!(aps.nwk().mac().tx_history().is_empty(), "nothing is sent");
    }

    /// A second transaction while one is in flight is refused.
    #[test]
    fn only_one_fragmented_transaction_at_a_time() {
        let mut aps = node();
        let data = payload();
        let req = request(&data, ApsAddress::Short(PEER), ApsAddressMode::Short, options(false, true));
        assert_ok!(block_on(aps.apsde_data_request(&req)));
        assert_eq!(block_on(aps.apsde_data_request(&req)).err(), Some(ApsStatus::TableFull));
    }

    /// Every block of an APS-secured transaction is secured on its own with
    /// a fresh frame counter, and an unsecured ACK cannot complete it.
    #[test]
    fn secured_blocks_use_fresh_counters_and_need_a_secured_ack() {
        let mut aps = node();
        let key = [0x77; 16];
        aps.aib_mut().aps_trust_center_address = PEER_IEEE;
        aps.nwk_mut().update_neighbor_address(PEER, PEER_IEEE);
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: PEER_IEEE,
            key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 10,
            outgoing_frame_counter_limit: 1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));
        let data = payload();
        let confirm = assert_ok!(block_on(aps.apsde_data_request(&request(
            &data,
            ApsAddress::Short(PEER),
            ApsAddressMode::Short,
            options(true, true),
        ))));
        let frames = assert_some!(sent_aps_frames(&aps));
        assert_eq!(frames.len(), 5, "200 octets in 48-octet secured blocks");
        let mut counters = Vec::new();
        for frame in &frames {
            let (header, header_len) = assert_some!(ApsHeader::parse(frame));
            assert!(header.frame_control.security(), "every block is APS-secured");
            let (sec, _) = assert_some!(ApsSecurityHeader::parse(assert_some!(frame.get(header_len..))));
            counters.push(sec.frame_counter);
        }
        counters.dedup();
        assert_eq!(counters.len(), 5, "no frame counter is reused");

        receive(&mut aps, &ack_frame(confirm.aps_counter, 0, 0xFF));
        assert!(aps.fragmented_tx_active(), "unsecured ACK is ignored");
    }
}
