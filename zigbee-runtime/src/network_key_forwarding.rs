//! R22 parent Network-Key update distribution.
//!
//! The security snapshot's explicit zero-destination bit is the write-ahead
//! intent: a merely staged or router-addressed key never implies fanout.
//! Child membership is recovered from the child journal.
//! Progress needs no extra flash writes: after reset we conservatively repeat
//! the bounded window with fresh reserved NWK counters. A retained previous
//! key is never selected for transmission.

use crate::{
    TrustCenterMode,
    ZigbeeDevice,
    role,
    security_store::{self, PersistentSecurityState, SecurityStateStore},
};
use zigbee_mac::MacDriver;
use zigbee_nwk::{IndirectFrameKind, neighbor::MAX_NEIGHBORS};
use zigbee_types::ShortAddress;

/// Bits in one word (a `u32`) of a [`DeliveredMask`].
const WORD_BITS: usize = size_of::<u32>().strict_mul(8);
/// Words of a [`DeliveredMask`]: one bit per neighbor-table position.
const MASK_WORDS: usize = MAX_NEIGHBORS.div_ceil(WORD_BITS);
/// Bits in a [`DeliveredMask`].
const MASK_BITS: usize = MASK_WORDS.strict_mul(WORD_BITS);
const _: () = assert!(MAX_NEIGHBORS <= MASK_BITS, "every child position needs a delivery bit");
const _: () = assert!(MASK_BITS <= 1_usize << u8::BITS, "the round-robin cursor is stored in a `u8`");

/// Runtime policy default, matching the existing eight-second indirect queue
/// lifetime.
///
/// This is NOT an R22 numeric recommendation: the recommended maximum
/// polling interval comes from the application profile. Products must configure
/// their profile's interval before restoring/arming forwarding.
pub const DEFAULT_NETWORK_KEY_MAX_POLL_INTERVAL_US: u32 = 8_000_000;

/// Default-policy fanout window (twice the default maximum poll interval).
///
/// Not a mandatory Trust Center pre-switch delay. A TC may choose an
/// independent propagation grace; first-switch grace is a strategy, not this
/// R22 obligation. Use [`ZigbeeDevice::network_key_forwarding_window_us`] for
/// configured policy.
pub const NETWORK_KEY_DISTRIBUTION_WINDOW_US: u32 = 2 * DEFAULT_NETWORK_KEY_MAX_POLL_INTERVAL_US;

/// A parent's forwarding of a committed Network-Key update to its Rx-off
/// children.
pub struct ParentNetworkKeyForwarding {
    /// A committed key is being forwarded.
    armed:             bool,
    /// Fingerprint of the child order the delivery bits index.
    child_fingerprint: u32,
    /// Child position the next round-robin attempt starts from.
    cursor:            u8,
    /// One bit per child position that acknowledged the key.
    delivered:         DeliveredMask,
    /// The distribution window elapsed.
    expired:           bool,
    /// The key being forwarded.
    key:               [u8; 16],
    /// Its key sequence number.
    sequence:          u8,
    /// When the window started
    /// ([`zigbee_mac::PlatformServices::monotonic_micros`]).
    started_at:        u32,
    /// Length of the distribution window (twice the maximum poll interval).
    window_us:         u32,
}

impl ParentNetworkKeyForwarding {
    /// Nothing armed, with the default window.
    pub(crate) const fn new() -> Self {
        Self {
            armed:             false,
            child_fingerprint: 0,
            cursor:            0,
            delivered:         [0; MASK_WORDS],
            expired:           false,
            key:               [0; 16],
            sequence:          0,
            started_at:        0,
            window_us:         NETWORK_KEY_DISTRIBUTION_WINDOW_US,
        }
    }
}

impl<M: MacDriver, R: role::Parenting> ZigbeeDevice<M, R> {
    /// Checkpoint the staged update and initiate this parent's Rx-off fanout.
    ///
    /// The TC calls this for an originating all-zero-destination descriptor,
    /// normally broadcast distribution. Router-addressed unicast distribution
    /// does NOT itself imply fanout. This call does not need to send a
    /// Transport-Key command to itself. An already-checkpointed key is safe:
    /// snapshot already carrying intent also arms without another write.
    /// Receiving parents and restored parents arm the same state automatically
    /// after snapshot commit/restore.
    /// Returns false if there is no staged key. This does not transmit or
    /// claim delivery; [`Self::service_parent_commands`] performs bounded work.
    /// Repeated calls for the same key do not restart its forwarding window.
    ///
    /// # Errors
    ///
    /// [`security_store::Error::Corrupt`] on a network without a centralized
    /// Trust Center or when APS refuses the request,
    /// [`security_store::Error::NotFound`] without a commissioned snapshot, and
    /// the store's error if the snapshot cannot be read or written.
    #[inline]
    pub fn begin_network_key_forwarding<S>(&mut self, store: &mut S) -> Result<bool, security_store::Error>
    where
        S: SecurityStateStore,
    {
        if self.trust_center_mode() != TrustCenterMode::Centralized {
            return Err(security_store::Error::Corrupt);
        }
        let Some(sequence) = self.bdb.zdo().nwk().security().staged_key().map(|key| key.seq_number) else {
            return Ok(false);
        };
        let state = store.load()?.ok_or(security_store::Error::NotFound)?;
        if !state.commissioned {
            return Err(security_store::Error::NotFound);
        }
        self.bdb
            .zdo_mut()
            .aps_mut()
            .request_network_key_forwarding(sequence)
            .map_err(|_refused| security_store::Error::Corrupt)?;
        self.refresh_security_state(store)?;
        Ok(R::parent_state(&self.role_state).network_key_forwarding.armed)
    }

    /// Withdraw the queued key transports of the armed update.
    fn cancel_network_key_forwarding(&mut self) {
        let state = &R::parent_state(&self.role_state).network_key_forwarding;
        if !state.armed {
            return;
        }
        let kind = IndirectFrameKind::NetworkKeyUpdate(state.sequence);
        // Queue membership, not current neighbors: eviction/address changes
        // must not strand an obsolete key transport.
        loop {
            let pending_child = self
                .bdb
                .zdo()
                .nwk()
                .indirect_queue()
                .pending_children()
                .find(|pending| self.bdb.zdo().nwk().has_pending_indirect_kind(*pending, kind));
            let Some(child) = pending_child else { break };
            if self.bdb.zdo_mut().nwk_mut().cancel_pending_indirect_kind(child, kind).is_err() {
                // NWK removes the frame before clearing Frame Pending.
                log::warn!("[Runtime] Network-Key pending-bit clear failed");
            }
        }
    }

    /// Record that `child` acknowledged key `sequence`.
    pub(crate) fn complete_child_network_key_forwarding(&mut self, child: ShortAddress, sequence: u8) {
        self.refresh_forwarding_child_order();
        let position =
            self.bdb.zdo().nwk().neighbor_table().children().position(|entry| entry.network_address == child);
        let state = &mut R::parent_state_mut(&mut self.role_state).network_key_forwarding;
        if state.armed
            && state.sequence == sequence
            && let Some(index) = position
        {
            set_delivered(&mut state.delivered, index);
        }
    }

    /// Whether the full distribution window for this committed key elapsed.
    ///
    /// This is only the *local fanout* deadline, starting at snapshot commit;
    /// it is not evidence of delivery to remote children or a mandatory
    /// pre-switch grace. Reset conservatively restarts the configured window.
    #[must_use = "the deadline is only queried"]
    #[inline]
    pub fn network_key_distribution_window_complete(&self, sequence: u8) -> bool {
        let state = &R::parent_state(&self.role_state).network_key_forwarding;
        state.armed
            && state.sequence == sequence
            && (state.expired
                || self.bdb.zdo().nwk().mac().monotonic_micros().wrapping_sub(state.started_at) >= state.window_us)
    }

    /// Twice this parent's configured profile maximum polling interval.
    #[must_use = "the window is only queried"]
    #[inline]
    pub fn network_key_forwarding_window_us(&self) -> u32 {
        R::parent_state(&self.role_state).network_key_forwarding.window_us
    }

    /// Retire expired/superseded work before any queued MAC data poll.
    pub(crate) fn prune_network_key_forwarding(&mut self) -> bool {
        let state = &R::parent_state(&self.role_state).network_key_forwarding;
        if !state.armed {
            return false;
        }
        let sequence = state.sequence;
        let security = self.bdb.zdo().nwk().security();
        let current = security.staged_key().or_else(|| security.active_key());
        let expired = self.network_key_distribution_window_complete(sequence);
        if !current.is_some_and(|entry| entry.seq_number == sequence && entry.key == state.key)
            || expired
            || self.bdb.zdo().aps().network_key_forwarding_intent().is_some()
        {
            // In particular, an uncommitted superseding key cannot cause
            // further transmission of a previously queued update.
            self.cancel_network_key_forwarding();
            R::parent_state_mut(&mut self.role_state).network_key_forwarding.expired |= expired;
            return false;
        }
        true
    }

    /// Arm (or disarm) forwarding from a committed security snapshot.
    pub(crate) fn record_parent_network_key_snapshot(&mut self, snapshot: &PersistentSecurityState) {
        let target = if snapshot.commissioned
            && snapshot.staged_network_key_present
            && snapshot.network_key_forwarding_pending
            && self.trust_center_mode() == TrustCenterMode::Centralized
        {
            if snapshot.secondary_network_key_is_previous {
                Some((snapshot.network_key, snapshot.key_sequence))
            } else {
                Some((snapshot.staged_network_key, snapshot.staged_key_sequence))
            }
        } else {
            None
        };
        let current = &R::parent_state(&self.role_state).network_key_forwarding;
        if target.is_some_and(|(key, sequence)| current.armed && current.key == key && current.sequence == sequence) {
            return;
        }
        self.cancel_network_key_forwarding();
        let now = self.bdb.zdo().nwk().mac().monotonic_micros();
        let state = &mut R::parent_state_mut(&mut self.role_state).network_key_forwarding;
        let window_us = state.window_us;
        *state = ParentNetworkKeyForwarding::new();
        state.window_us = window_us;
        if let Some((key, sequence)) = target {
            state.key = key;
            state.sequence = sequence;
            state.started_at = now;
            state.armed = true;
        }
    }

    /// Clear the delivery bits when the child order changed.
    fn refresh_forwarding_child_order(&mut self) {
        // Delivery bits index child iteration order, unlike the
        // order-independent durable child-table fingerprint. A changed order
        // must clear the bits.
        let mut fingerprint = 0x811C_9DC5_u32;
        for child in self.bdb.zdo().nwk().neighbor_table().children() {
            for byte in child
                .ieee_address
                .into_iter()
                .chain(child.network_address.get().to_le_bytes())
                .chain([u8::from(child.rx_on_when_idle)])
            {
                fingerprint = (fingerprint ^ u32::from(byte)).wrapping_mul(0x0100_0193);
            }
        }
        let state = &mut R::parent_state_mut(&mut self.role_state).network_key_forwarding;
        if state.child_fingerprint != fingerprint {
            state.child_fingerprint = fingerprint;
            state.delivered = [0; MASK_WORDS];
        }
    }

    /// Queue the key for the next undelivered Rx-off child, round-robin.
    pub(crate) async fn service_network_key_forwarding(&mut self) {
        if !self.prune_network_key_forwarding() {
            return;
        }
        self.refresh_forwarding_child_order();
        let state = &R::parent_state(&self.role_state).network_key_forwarding;
        let sequence = state.sequence;
        let delivered = state.delivered;
        let cursor = usize::from(state.cursor);
        let kind = IndirectFrameKind::NetworkKeyUpdate(sequence);
        // One queue attempt per call bounds future size and radio work. A
        // full queue or expired indirect transaction is retried on a later
        // service call, never mistaken for successful delivery.
        let child = self
            .bdb
            .zdo()
            .nwk()
            .neighbor_table()
            .children()
            .enumerate()
            .filter(|&(index, entry)| {
                !entry.rx_on_when_idle
                    && !is_delivered(delivered, index)
                    && !self.bdb.zdo().nwk().has_pending_indirect_kind(entry.network_address, kind)
            })
            // Round-robin from the cursor: positions at or after it first.
            .min_by_key(|&(index, _)| (index < cursor, index))
            .map(|(index, entry)| (index, entry.network_address, entry.ieee_address));
        if let Some((index, short, ieee)) = child {
            let next = index.checked_add(1).filter(|next| *next < MASK_BITS).and_then(|next| u8::try_from(next).ok());
            R::parent_state_mut(&mut self.role_state).network_key_forwarding.cursor = next.unwrap_or(0);
            if let Err(error) = self.bdb.zdo_mut().aps_mut().forward_network_key_update(short, &ieee, sequence).await {
                log::warn!("[Runtime] Network-Key forwarding to {short:?} deferred: {error:?}");
            }
        }
    }

    /// Configure the profile's recommended maximum poll interval before
    /// restore/arming. Reapply the same product policy on every boot.
    ///
    /// Zero and intervals whose doubled duration reaches the wrapping clock's
    /// half range are rejected. Changing an already armed window is rejected.
    ///
    /// # Errors
    ///
    /// [`security_store::Error::Corrupt`] for a rejected interval or an armed
    /// window.
    #[inline]
    pub fn set_network_key_forwarding_max_poll_interval_us(
        &mut self,
        max_poll_us: u32,
    ) -> Result<(), security_store::Error> {
        let state = &mut R::parent_state_mut(&mut self.role_state).network_key_forwarding;
        let window_us = max_poll_us.checked_mul(2).filter(|window| *window != 0 && *window <= i32::MAX.cast_unsigned());
        match window_us {
            Some(window) if !state.armed => {
                state.window_us = window;
                Ok(())
            },
            _ => Err(security_store::Error::Corrupt),
        }
    }
}

/// One delivery bit per neighbor-table child position: one word for router
/// images (32 neighbors), five for the 160-entry coordinator NCP table
/// (`ncp-capacity`).
type DeliveredMask = [u32; MASK_WORDS];

/// Whether the child at `index` acknowledged the key (a position beyond the
/// mask never did).
const fn is_delivered(mask: DeliveredMask, index: usize) -> bool {
    match mask.get(index.div_euclid(WORD_BITS)) {
        Some(word) => *word & (1 << index.rem_euclid(WORD_BITS)) != 0,
        None => false,
    }
}

/// Record that the child at `index` acknowledged the key.
const fn set_delivered(mask: &mut DeliveredMask, index: usize) {
    if let Some(word) = mask.get_mut(index.div_euclid(WORD_BITS)) {
        *word |= 1 << index.rem_euclid(WORD_BITS);
    }
}
