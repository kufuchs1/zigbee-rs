//! Polls from devices that are no longer children of this node (router
//! builds).
//!
//! A parent drops a child without telling it when the child's End Device
//! Timeout runs out, when a restored child that never confirmed itself is
//! given up at a Parent Announce, and when a child that moved to another
//! parent is evicted. Such a device keeps polling: the MAC acknowledges each
//! poll (Frame Pending 0), so it believes its parent is alive, while no
//! parent serves its address any more: it can report, but commands,
//! configuration, binding and OTA to it fail until it is re-paired or power
//! cycled.
//!
//! An `EmberZNet` parent answers such a poll with a NWK Leave (request,
//! rejoin): the device rejoins and is served again. This node does the
//! same: the Leave (NWK-secured) waits in the indirect queue with Frame
//! Pending armed, and goes out at the device's next poll (its MAC
//! acknowledgement for this poll has already said "no data"). Each source
//! gets at most one Leave per [`STRAY_POLL_LEAVE_INTERVAL_US`]; the last
//! [`MAX_STRAY_POLLERS`] sources are remembered. A forged poll can trigger
//! no more than a rejoin of the device it names, as with `EmberZNet`.

use crate::{
    IndirectFrameKind,
    NwkLayer,
    frames::{LeaveCommand, NwkCommandId, NwkFrameControl, NwkFrameType, NwkHeader},
    nlde::{MAX_NWK_FRAME, is_unicast_address},
    nwk_commands::command_frame,
};
use heapless::Vec;
use zigbee_mac::MacDriver;
use zigbee_types::{MacAddress, ShortAddress};

/// The sources of stray polls remembered for the rate limit.
pub const MAX_STRAY_POLLERS: usize = 8;

/// The shortest time between two Leaves for one stray poller.
pub const STRAY_POLL_LEAVE_INTERVAL_US: u32 = 30_000_000;

/// The sources of the last stray polls answered with a Leave, with when.
pub(crate) struct StrayPollers {
    /// (source, MAC clock of its last Leave), least recently answered first.
    answered: Vec<(ShortAddress, u32), MAX_STRAY_POLLERS>,
}

impl StrayPollers {
    /// Whether `source` may get a Leave `now_us`; if so, it is remembered as
    /// answered now (the least recently answered source makes room).
    fn admit(&mut self, source: ShortAddress, now_us: u32) -> bool {
        let known = self.answered.iter().position(|&(address, _)| address == source);
        let recent = known
            .and_then(|position| self.answered.get(position))
            .is_some_and(|&(_, last_us)| now_us.wrapping_sub(last_us) < STRAY_POLL_LEAVE_INTERVAL_US);
        if recent {
            return false;
        }
        // The source itself, or the least recently answered one, makes room.
        let room = known.or_else(|| self.answered.is_full().then_some(0));
        if let Some(position) = room {
            let _: (ShortAddress, u32) = self.answered.remove(position);
        }
        // Room was made above.
        self.answered.push((source, now_us)).unwrap_or_else(drop);
        true
    }

    /// Forget every source: the network is left.
    pub(crate) fn clear(&mut self) { self.answered.clear(); }

    /// Nothing remembered.
    pub(crate) const fn new() -> Self { Self { answered: Vec::new() } }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, retries, stray polls)"
)]
impl<M: MacDriver> NwkLayer<M> {
    /// A device that is not a child of this node polled from `source`, a
    /// short address of this PAN: queue a NWK Leave (request, rejoin) for
    /// its next poll, at most once per [`STRAY_POLL_LEAVE_INTERVAL_US`].
    /// Whether one was queued.
    pub(crate) fn answer_stray_poll(&mut self, source: ShortAddress) -> bool {
        if !self.can_route() || !is_unicast_address(source) || source == self.nib.network_address {
            return false;
        }
        let now_us = self.mac.monotonic_micros();
        if !self.stray_pollers.admit(source, now_us) {
            return false;
        }
        let command = LeaveCommand::new(true, false, true);
        let header = NwkHeader {
            frame_control:     NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Command))
                .with_protocol_version(0x02)
                .with_security(self.nib.security_enabled),
            dst_addr:          source,
            src_addr:          self.nib.network_address,
            radius:            1,
            seq_number:        self.nib.next_seq(),
            dst_ieee:          None,
            src_ieee:          None,
            multicast_control: None,
            source_route:      None,
        };
        let mut buf = [0_u8; MAX_NWK_FRAME];
        let Some(frame) = command_frame::<8>(NwkCommandId::Leave, &[command.serialize()])
            .ok()
            .and_then(|payload| self.build_nwk_frame(&header, &payload, &mut buf).ok())
            .and_then(|len| buf.get(..len))
        else {
            log::warn!("[NWK] Leave for the stray poller 0x{:04X} not built", source.get());
            return false;
        };
        let Some(slot) = self.indirect.enqueue_tagged_with_slot(source, frame, IndirectFrameKind::Leave, now_us) else {
            log::warn!("[NWK] Indirect queue full: no Leave for the stray poller 0x{:04X}", source.get());
            return false;
        };
        if self.mac.set_indirect_data_pending(MacAddress::Short(self.nib.pan_id, source), true).is_err() {
            self.indirect.remove_slot(slot);
            log::warn!("[NWK] Frame Pending for the stray poller 0x{:04X} not armed", source.get());
            return false;
        }
        self.counters.stray_poll_leaves = self.counters.stray_poll_leaves.wrapping_add(1);
        log::info!(
            "[NWK] 0x{:04X} polls but is no child of ours: a Leave (rejoin) waits for its next poll",
            source.get()
        );
        true
    }
}
