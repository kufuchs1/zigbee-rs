//! Broadcasts to all devices (0xFFFF) held for sleepy children (router
//! builds).
//!
//! A broadcast to 0xFFFF is meant for every device, end devices with their
//! receiver off included (R22 Table 3-71), but a sleepy child does not hear
//! it on air. `EmberZNet` keeps a copy for such children for about 7.7 s
//! and hands it out at their polls; so does this node: the last 0xFFFF
//! broadcast it sent or relayed is held in one slot, every sleepy child of
//! this node has a pending bit for it
//! ([`crate::neighbor::Entry::broadcast_pending`]) and Frame Pending armed, and
//! the child's next poll gets the frame (re-secured with a fresh counter, as
//! any indirect frame). The slot expires after the indirect hold
//! ([`crate::indirect::Queue::hold_ms`], 7.68 s by default); a newer 0xFFFF
//! broadcast takes it over.
//!
//! A child that polls every few seconds (many Tuya and IKEA devices) so
//! gets zigpy's channel change (`Mgmt_NWK_Update_req`, 5 broadcasts to
//! 0xFFFF 1 s apart) and follows it instead of losing its parent.

use crate::{NwkLayer, NwkStatus, frames::NwkHeader, neighbor::Relationship, nlde::MAX_NWK_FRAME};
use heapless::Vec;
use zigbee_mac::MacDriver;
use zigbee_types::{MacAddress, ShortAddress};

/// The 0xFFFF broadcast held for the sleepy children.
pub struct HeldBroadcast {
    /// The NWK frame as it went on air.
    frame:    Vec<u8, MAX_NWK_FRAME>,
    /// When it went on air (µs of the MAC clock).
    since_us: u32,
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, retries, sleepy broadcasts)"
)]
impl<M: MacDriver> NwkLayer<M> {
    /// Whether `child` still waits for the held broadcast.
    pub(crate) fn child_awaits_broadcast(&self, child: ShortAddress) -> bool {
        self.held_broadcast.is_some()
            && self.neighbors.find_by_short(child).is_some_and(|entry| entry.broadcast_pending)
    }

    /// Drop the held broadcast once the indirect hold has passed since it
    /// went on air: the children that did not poll for it lose it, and
    /// their Frame Pending is cleared unless other frames wait for them.
    pub(crate) fn expire_held_broadcast(&mut self) {
        let now_us = self.mac.monotonic_micros();
        let hold_us = u32::from(self.indirect.hold_ms()).saturating_mul(1_000);
        if self.held_broadcast.as_ref().is_none_or(|held| now_us.wrapping_sub(held.since_us) < hold_us) {
            return;
        }
        self.held_broadcast = None;
        let pan_id = self.nib.pan_id;
        let (mac, indirect) = (&mut self.mac, &self.indirect);
        for entry in self.neighbors.iter_mut_all().filter(|entry| entry.broadcast_pending) {
            entry.broadcast_pending = false;
            if !indirect.has_pending(entry.network_address) {
                mac.set_indirect_data_pending(MacAddress::Short(pan_id, entry.network_address), false)
                    .unwrap_or_else(drop);
            }
        }
    }

    /// The held broadcast, re-secured into `output` for `child`'s poll, when
    /// the child still waits for it: its length.
    ///
    /// # Errors
    ///
    /// The status of re-securing it ([`Self::refresh_indirect_frame`]).
    pub(crate) fn held_broadcast_for(
        &mut self,
        child: ShortAddress,
        output: &mut [u8; MAX_NWK_FRAME],
    ) -> Result<Option<usize>, NwkStatus> {
        self.expire_held_broadcast();
        if !self.child_awaits_broadcast(child) {
            return Ok(None);
        }
        let Some(held) = self.held_broadcast.take() else {
            return Ok(None);
        };
        let refreshed = self.refresh_indirect_frame(&held.frame, output);
        self.held_broadcast = Some(held);
        refreshed.map(Some)
    }

    /// `frame`, a broadcast this node just put on air, goes to all devices
    /// (0xFFFF): hold it for the sleepy children, each of which gets its
    /// pending bit and Frame Pending armed. The previous one is dropped.
    pub(crate) fn hold_for_sleepy_children(&mut self, frame: &[u8]) {
        if NwkHeader::parse(frame).is_none_or(|(header, _)| header.dst_addr != ShortAddress::BROADCAST) {
            return;
        }
        if !self.neighbors.children().any(|entry| !entry.rx_on_when_idle && entry.relationship == Relationship::Child) {
            return;
        }
        let Ok(copy) = Vec::from_slice(frame) else {
            return;
        };
        self.held_broadcast = Some(HeldBroadcast { frame: copy, since_us: self.mac.monotonic_micros() });
        let pan_id = self.nib.pan_id;
        let mac = &mut self.mac;
        let mut held_for = 0_u16;
        for entry in self
            .neighbors
            .iter_mut_all()
            .filter(|entry| entry.active && entry.relationship == Relationship::Child && !entry.rx_on_when_idle)
        {
            // A child the MAC cannot flag gets nothing: it would not poll
            // for it before its usual time anyway.
            entry.broadcast_pending =
                mac.set_indirect_data_pending(MacAddress::Short(pan_id, entry.network_address), true).is_ok();
            if entry.broadcast_pending {
                held_for = held_for.saturating_add(1);
            }
        }
        log::debug!("[NWK] Broadcast to all devices held for {held_for} sleepy children");
    }

    /// `child` polled and got the held broadcast: it waits for it no more.
    pub(crate) fn note_held_broadcast_delivered(&mut self, child: ShortAddress) {
        if let Some(entry) = self.neighbors.find_by_short_mut(child) {
            entry.broadcast_pending = false;
        }
    }
}
