//! Crash-safe persistence hooks for commissioning security state.

use crate::attributes::NodeJoinLinkKeyType;
use zigbee_aps::security::{AesKey, ApsKeyType};
use zigbee_types::IeeeAddress;

/// Official Telink outgoing-security-counter reservation size.
pub const FRAME_COUNTER_RESERVATION_SIZE: u32 = 0x400;

/// A durably persisted counter range `[current, limit)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime's security store builds reservations with struct literals; a constructor belongs to the \
              integration step"
)]
pub struct CounterReservation {
    pub current: u32,
    pub limit:   u32,
}

impl CounterReservation {
    /// Whether the range holds at least one counter value.
    #[inline]
    #[must_use = "the reservation is only read"]
    pub const fn is_valid(self) -> bool { self.current < self.limit }
}

/// Network state available immediately after the Network-Key Transport-Key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime's security store tests build network states with struct literals"
)]
pub struct NetworkSecurityState {
    pub channel:                 u8,
    pub depth:                   u8,
    pub extended_pan_id:         IeeeAddress,
    pub ieee_address:            IeeeAddress,
    pub key_sequence:            u8,
    pub network_key:             AesKey,
    /// Link-key regime that decrypted the initial network key.
    pub node_join_link_key_type: NodeJoinLinkKeyType,
    pub outgoing_frame_counter:  u32,
    pub pan_id:                  u16,
    pub parent_address:          u16,
    pub short_address:           u16,
    /// Security model learned from the initial Network-Key Transport-Key.
    pub trust_center_address:    IeeeAddress,
    /// `nwkUpdateId` as the NIB holds it, or `0` when it is not known-good.
    pub update_id:               u8,
    /// Whether [`Self::update_id`] is an authoritative network update state.
    ///
    /// Carried explicitly so persistence can never promote the placeholder of
    /// an unknown state into a known `0` (see
    /// [`Nib::nwk_update_id`](zigbee_nwk::nib::Nib::nwk_update_id)).
    pub update_id_valid:         bool,
}

/// Unique Trust Center link-key state installed during commissioning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime's security store tests build link-key states with struct literals"
)]
pub struct TrustCenterLinkKeyState {
    pub incoming_frame_counter: u32,
    pub incoming_frame_counter_valid: bool,
    pub key: AesKey,
    pub key_type: ApsKeyType,
    pub outgoing_frame_counter: u32,
    pub partner_address: IeeeAddress,
}

/// Persistence failure reported synchronously to commissioning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "re-exported at the crate root under this name, which zigbee-runtime implements against"
)]
pub enum SecurityPersistenceError {
    /// The reserved counter range would pass the counter's maximum.
    CounterExhausted,
    /// The state to persist contradicts the persisted one.
    InvalidState,
    /// The storage failed to write.
    Storage,
}

/// Synchronous persistence required before commissioning may use security keys.
pub trait SecurityPersistence {
    /// Mark a distributed-security network commissioned after `Device_annce`.
    ///
    /// Distributed networks have no Trust Center and therefore no unique-TCLK
    /// exchange to provide the centralized commit point.
    ///
    /// # Errors
    ///
    /// The commit could not be made durable.
    fn commit_distributed_network(&mut self) -> Result<(), SecurityPersistenceError>;

    /// Persist final TCLK counters and mark the network valid after
    /// Confirm-Key.
    ///
    /// # Errors
    ///
    /// The state could not be made durable, or contradicts the persisted one.
    fn commit_network(
        &mut self,
        trust_center_link_key: &TrustCenterLinkKeyState,
    ) -> Result<(), SecurityPersistenceError>;

    /// Persist the network identity/key and reserve the global outgoing range.
    ///
    /// # Errors
    ///
    /// The state could not be made durable, contradicts the persisted one, or
    /// the counter range is exhausted.
    fn reserve_network_security(
        &mut self,
        state: &NetworkSecurityState,
    ) -> Result<CounterReservation, SecurityPersistenceError>;

    /// Persist the unique TCLK and reserve its per-key outgoing range.
    ///
    /// # Errors
    ///
    /// The state could not be made durable, contradicts the persisted one, or
    /// the counter range is exhausted.
    fn reserve_trust_center_link_key(
        &mut self,
        state: &TrustCenterLinkKeyState,
    ) -> Result<CounterReservation, SecurityPersistenceError>;
}
