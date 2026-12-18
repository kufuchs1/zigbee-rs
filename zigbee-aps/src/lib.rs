//! Zigbee PRO R22 Application Support Sub-layer (APS).
//!
//! This crate implements the APS layer of the Zigbee stack, providing:
//! - APS frame construction and parsing
//! - APS Data Entity (APSDE-DATA) service
//! - APS Management Entity (APSME) — binding, group, key management
//! - APS Information Base (AIB)
//! - APS-level security (link key encryption)
//!
//! # Architecture
//! ```text
//! ┌──────────────────────────────────────┐
//! │  ZDO / ZCL / Application             │
//! └──────────────┬───────────────────────┘
//!                │ APSDE-DATA / APSME-*
//! ┌──────────────┴───────────────────────┐
//! │  APS Layer (this crate)              │
//! │  ├── apsde: data service             │
//! │  ├── apsme: management entity        │
//! │  ├── aib: APS information base       │
//! │  ├── frames: APS frame codec         │
//! │  ├── binding: binding table          │
//! │  ├── group: group table              │
//! │  └── security: APS encryption        │
//! └──────────────┬───────────────────────┘
//!                │ NLDE-DATA / NLME-*
//! ┌──────────────┴───────────────────────┐
//! │  NWK Layer (zigbee-nwk)              │
//! └──────────────────────────────────────┘
//! ```

#![no_std]
// Const trait implementations of the standard library, so that const
// functions use `?`, the methods of Option and bool, `From`, `Ord` and slice
// ranges like the rest of the code: the APS header and command codecs, the
// auxiliary security header and its CCM* nonce, the fragment windows and the
// binding predicates are const functions. `==` on the frame type, the delivery
// mode and the binding destination in const functions (`derive_const`).
// Integer conversions that cannot lose bits (`widen`) or keep the low bits on
// purpose (`truncate`), also in constant contexts (`integer_widen_truncate`).
#![feature(
    const_bool,
    const_cmp,
    const_convert,
    const_index,
    const_option_ops,
    const_trait_impl,
    const_try,
    derive_const,
    integer_widen_truncate
)]

#[cfg(test)] extern crate alloc;
#[cfg(test)] extern crate std;

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;

pub mod aib;
pub mod apsde;
pub mod apsme;
pub mod binding;
pub mod fragment;
#[cfg(feature = "fragmentation")] mod fragment_tx;
pub mod frames;
pub mod group;
pub mod security;

use core::{
    mem::{self, offset_of},
    ops::{Deref, DerefMut},
};
/// Volatile wipe of secret material (re-exported from `zigbee-crypto`).
pub(crate) use zigbee_crypto::zeroize;
use zigbee_mac::MacDriver;
use zigbee_nwk::NwkLayer;
use zigbee_types::{ShortAddress, init_field};

// ── Well-known endpoints ────────────────────────────────────────

/// ZDO endpoint (Zigbee Device Object).
pub const ZDO_ENDPOINT: u8 = 0x00;

/// Minimum application endpoint.
pub const MIN_APP_ENDPOINT: u8 = 0x01;

/// Maximum application endpoint.
pub const MAX_APP_ENDPOINT: u8 = 0xF0;

/// Broadcast endpoint — delivers to all active endpoints on a device.
pub const BROADCAST_ENDPOINT: u8 = 0xFF;

// ── Well-known profile IDs ──────────────────────────────────────

/// Zigbee Device Profile (ZDP).
pub const PROFILE_ZDP: u16 = 0x0000;

/// Home Automation profile.
pub const PROFILE_HOME_AUTOMATION: u16 = 0x0104;

/// Smart Energy profile.
pub const PROFILE_SMART_ENERGY: u16 = 0x0109;

/// Zigbee Light Link (ZLL) profile.
pub const PROFILE_ZLL: u16 = 0xC05E;

/// Wildcard profile — matches any profile.
pub const PROFILE_WILDCARD: u16 = 0xFFFF;

// ── Table sizes and timing ──────────────────────────────────────

/// Maximum entries in APS duplicate rejection table.
///
/// A coordinator NCP (`ncp-capacity`) accepts the transactions of a whole
/// network inside one `apsDuplicateRejectionTimeout`: 64 entries, as the
/// stock `EmberZNet` NCP (`SL_ZIGBEE_APS_DUPLICATE_REJECTION_MAX_ENTRIES`),
/// so a retry whose acknowledgement was lost is still recognised after 63
/// other transactions (12 bytes each).
#[cfg(all(feature = "ncp-capacity", not(feature = "ncp-capacity-compact")))]
const APS_DUP_TABLE_SIZE: usize = 64;
/// Maximum entries in APS duplicate rejection table (compact coordinator
/// NCP).
#[cfg(feature = "ncp-capacity-compact")]
const APS_DUP_TABLE_SIZE: usize = 32;
/// Maximum entries in APS duplicate rejection table (router).
#[cfg(all(feature = "router", not(feature = "ncp-capacity")))]
const APS_DUP_TABLE_SIZE: usize = 16;
/// Maximum entries in APS duplicate rejection table (end device).
#[cfg(not(feature = "router"))]
const APS_DUP_TABLE_SIZE: usize = 4;
/// Entries of the APS duplicate-rejection table.
pub const APS_DUP_TABLE_CAPACITY: usize = APS_DUP_TABLE_SIZE;

/// Maximum entries in outbound APS ACK tracking table.
///
/// A coordinator NCP (`ncp-capacity`) tracks what its host may have in
/// flight plus [`APS_ACK_STACK_RESERVE`] for the stack's own acknowledged
/// frames (ZDO responses and the like): 36, 32 for the host (the 32 frames
/// an EZSP host such as bellows keeps in flight on a chip with 256 KiB of
/// RAM), or 12 on the compact tier. Each entry holds a copy of its frame
/// for the retries (about 170 bytes).
#[cfg(all(feature = "ncp-capacity", not(feature = "ncp-capacity-compact")))]
const APS_ACK_TABLE_SIZE: usize = 36;
/// Maximum entries in outbound APS ACK tracking table (compact coordinator
/// NCP).
#[cfg(feature = "ncp-capacity-compact")]
const APS_ACK_TABLE_SIZE: usize = 12;
/// Maximum entries in outbound APS ACK tracking table (router).
#[cfg(all(feature = "router", not(feature = "ncp-capacity")))]
const APS_ACK_TABLE_SIZE: usize = 8;
/// Maximum entries in outbound APS ACK tracking table (end device).
#[cfg(not(feature = "router"))]
const APS_ACK_TABLE_SIZE: usize = 4;

/// Entries of the outbound APS ACK table ([`ApsLayer::ack_slots_free`]).
pub const APS_ACK_TABLE_CAPACITY: usize = APS_ACK_TABLE_SIZE;
/// ACK-table entries a host-facing admission check leaves to the stack's own
/// acknowledged frames, so host traffic never forces the stack to evict.
pub const APS_ACK_STACK_RESERVE: usize = 4;
const _: () = assert!(APS_ACK_TABLE_SIZE >= APS_ACK_STACK_RESERVE, "the ACK table holds the stack's reserve");

/// `apscAckWaitDuration` — how long a transmitter waits for an APS
/// acknowledgement before retransmitting (R22 Table 2-24).
///
/// The normative value is `0.05 * 2 * nwkcMaxDepth` seconds. This stack's
/// `nwkcMaxDepth` is 15 (the `max_depth` default in [`zigbee_nwk::nib`]), so
/// the wait is 1.5 s.
///
/// It is expressed in microseconds because that is the unit of the stack's
/// only monotonic clock ([`zigbee_mac::PlatformServices::monotonic_micros`]).
/// Deriving the wait from that clock — rather than from how often the
/// application happens to call [`ApsLayer::age_ack_table`] — is what keeps the
/// retry interval identical on a 1 s router tick and on a sleepy device that
/// runs maintenance far more often.
pub const APS_ACK_WAIT_DURATION_US: u32 = 1_500_000;

/// Default indirect transaction lifetime of a remote parent.
///
/// `macTransactionPersistenceTime` 0x01F4 × aBaseSuperframeDuration, added to
/// the ACK wait of an extended-timeout send to a sleepy device that is not
/// our child (`adaptive-indirect`).
#[cfg(feature = "adaptive-indirect")]
pub const REMOTE_INDIRECT_HOLD_US: u32 = 7_680_000;

/// Retries of an acknowledged unicast after its first transmission.
const APS_ACK_RETRIES: u8 = 3;

/// Stack buffer holding secret material (plaintext keys, derived keys,
/// key-bearing command payloads) that is wiped on drop, on every return path.
pub(crate) struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// The secret `bytes`, wiped when the buffer is dropped.
    pub(crate) const fn new(bytes: [u8; N]) -> Self { Self(bytes) }

    /// An all-zero buffer, to be filled with secret material.
    pub(crate) const fn zeroed() -> Self { Self([0_u8; N]) }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) { zeroize(&mut self.0); }
}

impl<const N: usize> Deref for Secret<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] { &self.0 }
}

impl<const N: usize> DerefMut for Secret<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] { &mut self.0 }
}

// ── APS Status Codes (Zigbee spec R22 Table 2-27) ──────────────

/// APS layer status codes (Zigbee R22 Table 2-27).
///
/// The values of Table 2-27, plus the NLDE-DATA.confirm route statuses that
/// an APSDE-DATA.confirm passes through (R22 2.2.4.1.2: "any status value
/// returned from the NLDE-DATA.confirm primitive").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApsStatus {
    /// Request executed successfully.
    Success              = 0x00,
    /// A transmit request failed since the ASDU is too large and fragmentation
    /// is not supported.
    AsduTooLong          = 0xA0,
    /// A received fragmented frame could not be defragmented at the current
    /// time.
    DefragDeferred       = 0xA1,
    /// A received fragmented frame could not be defragmented since the device
    /// does not support fragmentation.
    DefragUnsupported    = 0xA2,
    /// A parameter value was out of range.
    IllegalRequest       = 0xA3,
    /// An APSME-UNBIND.request failed because the requested binding table
    /// entry was not found.
    InvalidBinding       = 0xA4,
    /// An APSME-REMOVE-GROUP.request was issued with a group identifier that
    /// does not appear in the group table.
    InvalidGroup         = 0xA5,
    /// A parameter value was invalid or out of range.
    InvalidParameter     = 0xA6,
    /// An APSDE-DATA.request requesting acknowledged transmission failed due
    /// to no acknowledgement being received.
    NoAck                = 0xA7,
    /// An APSDE-DATA.request with a destination addressing mode set to 0x00
    /// failed due to there being no devices bound to this device.
    NoBoundDevice        = 0xA8,
    /// An APSDE-DATA.request with a destination addressing mode set to 0x03
    /// failed due to no corresponding short (16-bit) address found in the
    /// address map table.
    NoShortAddress       = 0xA9,
    /// An APSDE-DATA.request with a destination addressing mode set to 0x00
    /// failed due to a binding table not being supported on the device.
    NotSupported         = 0xAA,
    /// An ASDU was received that was secured using a link key.
    SecuredLinkKey       = 0xAB,
    /// An ASDU was received that was secured using a network key.
    SecuredNwkKey        = 0xAC,
    /// An APSDE-DATA.request requesting security has resulted in an error
    /// during the corresponding security processing.
    SecurityFail         = 0xAD,
    /// An APSME-BIND.request or APSME-ADD-GROUP.request issued when the
    /// binding or group tables, respectively, were full.
    TableFull            = 0xAE,
    /// An ASDU was received without any security.
    Unsecured            = 0xAF,
    /// An APSME-GET.request or APSME-SET.request has been issued with an
    /// unknown attribute identifier.
    UnsupportedAttribute = 0xB0,
    /// NLDE-DATA.confirm pass-through: route discovery for the destination
    /// failed (NWK `ROUTE_DISCOVERY_FAILED`).
    RouteDiscoveryFailed = 0xD0,
    /// NLDE-DATA.confirm pass-through: the frame could not be routed (NWK
    /// `ROUTE_ERROR`).
    RouteError           = 0xD1,
}

impl From<ApsStatus> for u8 {
    /// The status code on the wire (R22 Table 2-27).
    #[inline]
    fn from(status: ApsStatus) -> Self {
        match status {
            ApsStatus::Success => 0x00,
            ApsStatus::AsduTooLong => 0xA0,
            ApsStatus::DefragDeferred => 0xA1,
            ApsStatus::DefragUnsupported => 0xA2,
            ApsStatus::IllegalRequest => 0xA3,
            ApsStatus::InvalidBinding => 0xA4,
            ApsStatus::InvalidGroup => 0xA5,
            ApsStatus::InvalidParameter => 0xA6,
            ApsStatus::NoAck => 0xA7,
            ApsStatus::NoBoundDevice => 0xA8,
            ApsStatus::NoShortAddress => 0xA9,
            ApsStatus::NotSupported => 0xAA,
            ApsStatus::SecuredLinkKey => 0xAB,
            ApsStatus::SecuredNwkKey => 0xAC,
            ApsStatus::SecurityFail => 0xAD,
            ApsStatus::TableFull => 0xAE,
            ApsStatus::Unsecured => 0xAF,
            ApsStatus::UnsupportedAttribute => 0xB0,
            ApsStatus::RouteDiscoveryFailed => 0xD0,
            ApsStatus::RouteError => 0xD1,
        }
    }
}

// ── APS address modes ───────────────────────────────────────────

/// APS addressing modes (Zigbee spec Table 2-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApsAddressMode {
    /// Indirect (via binding table).
    Indirect = 0x00,
    /// Group addressing (16-bit group address).
    Group    = 0x01,
    /// Direct short (16-bit NWK address + endpoint).
    Short    = 0x02,
    /// Direct extended (64-bit IEEE address + endpoint).
    Extended = 0x03,
}

// ── APS address ─────────────────────────────────────────────────

/// Destination/source address used in APS primitives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApsAddress {
    /// 64-bit IEEE extended address.
    Extended(zigbee_types::IeeeAddress),
    /// 16-bit group address.
    Group(u16),
    /// 16-bit NWK short address.
    Short(ShortAddress),
}

/// APS events counted since the layer was built, each count wrapping: the
/// APS side of `EmberZNet`'s counters, for a host's diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ApsCounters {
    /// APS-secured frames dropped because no key authenticated and
    /// decrypted them (or their auxiliary header did not parse).
    pub decrypt_failures: u32,
    /// APS-secured frames dropped as replays: their frame counter was not
    /// above the sender's floor.
    pub replays:          u32,
    /// Retransmissions of unicasts that waited for an APS ACK in vain.
    pub tx_retries:       u32,
}

/// Counters and last values of the APS security handshakes (Verify-Key,
/// Confirm-Key and the Trust Center commands), for diagnostics and the BDB
/// key-exchange state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApsSecurityHandshakeStats {
    /// Confirm-Key frames that did not authenticate as coming from the
    /// configured Trust Center under the unique Trust Center link key, or that
    /// were malformed or addressed elsewhere.
    ///
    /// Kept separate on purpose: the three Confirm-Key counters beside it
    /// (received, successes, rejections) are read by the BDB key-exchange
    /// state machine as security predicates (a rejection leaves the network),
    /// so an unauthenticated frame must never move them. This one is pure
    /// diagnostics — a forged or stray Confirm-Key is visible without being
    /// able to influence commissioning.
    pub confirm_key_ignored:             u32,
    /// Authenticated Confirm-Key frames received.
    pub confirm_key_received:            u32,
    /// Authenticated Confirm-Key frames whose status was a failure.
    pub confirm_key_rejections:          u32,
    /// Authenticated Confirm-Key frames whose status was a success.
    pub confirm_key_successes:           u32,
    /// Whether the last Confirm-Key was APS-secured.
    pub last_confirm_key_aps_secured:    bool,
    /// Destination IEEE address of the last Confirm-Key.
    pub last_confirm_key_destination:    zigbee_types::IeeeAddress,
    /// Security-control key identifier of the last Confirm-Key (0xFF: none
    /// yet).
    pub last_confirm_key_key_identifier: u8,
    /// Whether the last Confirm-Key was NWK-secured.
    pub last_confirm_key_nwk_secured:    bool,
    /// NWK source address of the last Confirm-Key (0xFFFF: none yet).
    pub last_confirm_key_source:         u16,
    /// Source IEEE address of the last Confirm-Key.
    pub last_confirm_key_source_ieee:    zigbee_types::IeeeAddress,
    /// Status of the last Confirm-Key (0xFF: none yet).
    pub last_confirm_key_status:         u8,
    /// Key type of the last Confirm-Key (0xFF: none yet).
    pub last_confirm_key_type:           u8,
    /// APS counter carried by the most recent Verify-Key transmission.
    ///
    /// This is the ordinary one-octet APS sequence counter, not an APS security
    /// frame counter. It is retained for wire diagnostics only; an
    /// acknowledgement of Verify-Key is never proof of link-key possession.
    pub last_verify_key_aps_counter:     u8,
    /// Legacy APS security frame-counter diagnostic.
    ///
    /// R22 requires Verify-Key to be sent without APS encryption, so compliant
    /// transmissions leave this at zero and do not consume the Trust Center
    /// link key's outgoing security counter.
    pub last_verify_key_frame_counter:   u32,
    /// Trust Center the most recent Verify-Key was sent to.
    pub last_verify_key_trust_center:    zigbee_types::IeeeAddress,
    /// Malformed or unauthenticated Trust Center command indications dropped
    /// before reaching the runtime.
    pub security_commands_ignored:       u32,
    /// Valid indications dropped because the single upper-layer handoff slot
    /// was still occupied.
    pub security_indications_dropped:    u32,
    /// Verify-Key frames sent.
    pub verify_key_sent:                 u32,
}

impl Default for ApsSecurityHandshakeStats {
    #[inline]
    fn default() -> Self {
        Self {
            confirm_key_ignored:             0,
            confirm_key_received:            0,
            confirm_key_rejections:          0,
            confirm_key_successes:           0,
            last_confirm_key_aps_secured:    false,
            last_confirm_key_destination:    [0_u8; 8],
            last_confirm_key_key_identifier: 0xFF,
            last_confirm_key_nwk_secured:    false,
            last_confirm_key_source:         0xFFFF,
            last_confirm_key_source_ieee:    [0_u8; 8],
            last_confirm_key_status:         0xFF,
            last_confirm_key_type:           0xFF,
            last_verify_key_aps_counter:     0,
            last_verify_key_frame_counter:   0,
            last_verify_key_trust_center:    [0_u8; 8],
            security_commands_ignored:       0,
            security_indications_dropped:    0,
            verify_key_sent:                 0,
        }
    }
}

/// Link-key regime that authenticated the initial Network-Key Transport-Key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkKeyJoinMethod {
    /// Centralized network using a partner-specific preconfigured key entry.
    CentralizedKeyPair,
    /// Centralized network using the configured precommissioned global key.
    CentralizedPreconfiguredGlobal,
    /// Distributed network using the distributed-security global key.
    DistributedSecurityGlobal,
}

// ── TX Options ──────────────────────────────────────────────────

/// APSDE-DATA.request TX options bitfield.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApsTxOptions {
    /// The flags, one bit each.
    bits: u8,
}

impl ApsTxOptions {
    /// Whether an APS acknowledgement is requested (TX options bit 2).
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn ack_request(self) -> bool { self.bits & 0x04 != 0 }

    /// Whether the ASDU may be fragmented (TX options bit 3).
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn fragmentation_permitted(self) -> bool { self.bits & 0x08 != 0 }

    /// Whether the APS security header carries the extended nonce (TX options
    /// bit 4).
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn include_extended_nonce(self) -> bool { self.bits & 0x10 != 0 }

    /// No flag set.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new() -> Self { Self { bits: 0 } }

    /// Whether APS security applies (TX options bit 0).
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn security_enabled(self) -> bool { self.bits & 0x01 != 0 }

    /// Whether the network key secures the frame instead of a link key
    /// (TX options bit 1).
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn use_nwk_key(self) -> bool { self.bits & 0x02 != 0 }

    /// The same, with [`Self::ack_request`] set to `on`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_ack_request(self, on: bool) -> Self {
        Self { bits: if on { self.bits | 0x04 } else { self.bits & !0x04 } }
    }

    /// The same, with [`Self::fragmentation_permitted`] set to `on`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_fragmentation_permitted(self, on: bool) -> Self {
        Self { bits: if on { self.bits | 0x08 } else { self.bits & !0x08 } }
    }

    /// The same, with [`Self::include_extended_nonce`] set to `on`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_include_extended_nonce(self, on: bool) -> Self {
        Self { bits: if on { self.bits | 0x10 } else { self.bits & !0x10 } }
    }

    /// The same, with [`Self::security_enabled`] set to `on`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_security_enabled(self, on: bool) -> Self {
        Self { bits: if on { self.bits | 0x01 } else { self.bits & !0x01 } }
    }

    /// The same, with [`Self::use_nwk_key`] set to `on`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_use_nwk_key(self, on: bool) -> Self {
        Self { bits: if on { self.bits | 0x02 } else { self.bits & !0x02 } }
    }
}

// ── The APS Layer ───────────────────────────────────────────────

/// Pending APS ACK to be sent (queued during receive processing).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PendingApsAck {
    /// APS counter of the acknowledged frame.
    pub aps_counter:  u8,
    /// APS security of the acknowledged data frame. When `Some`, the ACK is
    /// APS-secured with the same key, so the sender can authenticate that the
    /// acknowledgement came from the key holder.
    pub aps_security: Option<security::ApsKeyOrigin>,
    /// Cluster identifier of the acknowledged data frame.
    pub cluster_id:   u16,
    /// Acknowledgement-format sub-field (R22 §2.2.5.1.1.5).
    ///
    /// `true` acknowledges an APS *command* frame: the ACK carries neither
    /// endpoints nor cluster/profile identifiers. `false` acknowledges a data
    /// frame and echoes the addressing fields.
    pub command:      bool,
    /// NWK address of the acknowledged frame's sender.
    pub dst_addr:     ShortAddress,
    /// Destination endpoint of the ACK: the acknowledged frame's source.
    pub dst_endpoint: u8,
    /// Windowed acknowledgement of a fragmented transaction
    /// (R22 §2.2.5.2.3): when `Some`, the ACK carries the extended header with
    /// the block number of the receive window and the ACK bitfield.
    pub fragment:     Option<fragment::Ack>,
    /// Profile identifier of the acknowledged data frame.
    pub profile_id:   u16,
    /// Source endpoint of the ACK: the acknowledged frame's destination.
    pub src_endpoint: u8,
}

/// An APS unicast awaiting retransmission after its acknowledgement window.
///
/// Carries the destination alongside the frame so the retry repeats the
/// original *unicast* transmission (R22 §2.2.5.2.2).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ApsRetransmission {
    /// NWK destination of the original transmission.
    pub dst_addr: ShortAddress,
    /// The APS frame to send again.
    pub frame:    heapless::Vec<u8, 128>,
}

/// Stable identity of one acknowledged APS unicast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApsAckHandle {
    /// APS counter of the transaction.
    aps_counter: u8,
    /// NWK destination of the transaction.
    dst_addr:    u16,
    /// Generation of the ACK-table entry that tracks the transaction.
    generation:  u16,
}

impl ApsAckHandle {
    /// APS counter of the acknowledged unicast.
    #[inline]
    #[must_use = "the counter is only read"]
    pub const fn aps_counter(self) -> u8 { self.aps_counter }

    /// NWK destination of the acknowledged unicast.
    #[inline]
    #[must_use = "the destination is only read"]
    pub const fn destination(self) -> ShortAddress { ShortAddress::new(self.dst_addr) }

    /// The handle of the transaction to `dst_addr` with `aps_counter`,
    /// tracked by the ACK-table entry of `generation`.
    const fn new(dst_addr: u16, aps_counter: u8, generation: u16) -> Self { Self { aps_counter, dst_addr, generation } }
}

/// Current delivery state of an acknowledged APS unicast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApsAckStatus {
    /// The APS ACK arrived.
    Confirmed,
    /// The unicast still waits for its APS ACK, with retries left.
    Pending,
}

/// APS Tunnel command awaiting hop-by-hop delivery to a joining child.
#[cfg(any(feature = "router", test))]
#[derive(Debug, Clone)]
pub struct PendingApsTunnel {
    /// IEEE address of the joining child the tunnelled command is for.
    destination: zigbee_types::IeeeAddress,
    /// The tunnelled APS command frame.
    frame:       heapless::Vec<u8, 128>,
}

#[cfg(any(feature = "router", test))]
impl PendingApsTunnel {
    /// IEEE address of the joining child the tunnelled command is for.
    #[inline]
    #[must_use = "the destination is only read"]
    pub const fn destination(&self) -> zigbee_types::IeeeAddress { self.destination }

    /// The tunnelled APS command frame.
    #[inline]
    #[must_use = "the frame is only read"]
    pub fn frame(&self) -> &[u8] { self.frame.as_slice() }
}

/// APS duplicate rejection entry (R22 §2.2.8.4.2).
///
/// Holds the source address, the APS counter and *timing information*: the
/// monotonic timestamp at which the frame was accepted. Expiry compares that
/// timestamp with `apsDuplicateRejectionTimeout` (milliseconds) on the
/// platform's monotonic clock, so it no longer depends on how often the
/// runtime happens to call [`ApsLayer::age_dup_table`].
#[derive(Debug, Clone, Copy)]
struct ApsDuplicateEntry {
    /// Monotonic timestamp at which the transaction was accepted.
    accepted_at_us:  u32,
    /// Whether this slot is in use.
    active:          bool,
    /// APS counter of the accepted transaction.
    aps_counter:     u8,
    /// `Some(window)` for a *completed fragmented* transaction: every later
    /// block with this (source, APS counter) is a retransmission caused by a
    /// lost final acknowledgement, and `window` is the first block of the
    /// final receive window that acknowledgement must repeat
    /// (R22 §2.2.8.4.5.2). `None` for an unfragmented frame.
    fragment_window: Option<u8>,
    /// NWK source address of the accepted transaction.
    src_addr:        u16,
}

impl ApsDuplicateEntry {
    /// An unused slot.
    const fn empty() -> Self {
        Self {
            accepted_at_us:  0,
            active:          false,
            aps_counter:     0,
            fragment_window: None,
            src_addr:        0,
        }
    }
}

/// Reception state recorded for the frame currently awaiting an upper-layer
/// durable commit, so an abort can undo it (see
/// [`ApsLayer::abort_data_persistence`]).
#[derive(Debug, Clone, Copy)]
enum ApsRxRollback {
    /// Duplicate-rejection entry recorded for an accepted frame.
    Duplicate {
        /// NWK source address of the frame.
        src_addr:    u16,
        /// APS counter of the frame.
        aps_counter: u8,
    },
    /// A fragment block recorded in an in-progress reassembly session.
    #[cfg(feature = "fragmentation")]
    FragmentBlock {
        /// NWK source address of the transaction.
        src_addr:    u16,
        /// APS counter of the transaction.
        aps_counter: u8,
        /// The recorded block.
        block:       u8,
    },
}

/// What the transmission of an acknowledged frame waits for before its
/// acknowledgement wait starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteHold {
    /// The NWK layer refused the frame while a route discovery for its
    /// destination runs: the discovery's end.
    Discovery,
    /// Nothing: the frame went on air.
    None,
    /// The NWK layer keeps the frame until its route is found.
    Queued,
}

/// Tracks an outbound APS frame that requested an ACK.
#[derive(Debug, Clone)]
struct PendingApsAckEntry {
    /// Whether this slot is in use.
    active:           bool,
    /// APS counter of the sent frame.
    aps_counter:      u8,
    /// Whether the transmission this entry waits on waits for a route
    /// instead, and for what: its acknowledgement wait has not started.
    awaiting_route:   RouteHold,
    /// Whether an ACK has been received.
    confirmed:        bool,
    /// Destination short address.
    dst_addr:         u16,
    /// Monotonic in-RAM identity that prevents a stale handle from matching a
    /// later transaction which reused the same destination and APS counter.
    generation:       u16,
    /// Frame bytes held for retransmission.
    ///
    /// For an unsecured frame these are the exact bytes that went out. For an
    /// APS-secured frame they are the *plaintext* form — APS header followed
    /// by the unencrypted payload — because every retry has to be secured
    /// again with a fresh frame counter (see [`PendingApsSecurity`]).
    original_frame:   heapless::Vec<u8, 128>,
    /// Never evicted for another transaction ([`ApsLayer::set_pin_next_ack`]):
    /// a host's acknowledged unicast, whose outcome the host is waiting for.
    pinned:           bool,
    /// Remaining retries (decremented each timeout tick).
    retries:          u8,
    /// APS security context of the original transmission, when it was secured.
    security:         Option<PendingApsSecurity>,
    /// Acknowledgement wait of this transaction (`adaptive-indirect`).
    #[cfg(feature = "adaptive-indirect")]
    wait_us:          u32,
    /// Monotonic microsecond timestamp of the transmission this entry is
    /// currently waiting on — the original send, or the most recent retry.
    ///
    /// A single `u32` per entry (16 bytes for the whole 4-entry sensor table)
    /// is what turns [`ApsLayer::age_ack_table`] from "retransmit on every
    /// call" into a real [`APS_ACK_WAIT_DURATION_US`] timer. Compared with the
    /// monotonic clock by wrapping subtraction, so a `u32` microsecond counter
    /// rolling over (every ~71.6 min) is handled without any extra state.
    waiting_since_us: u32,
}

impl PendingApsAckEntry {
    /// Whether the transmission this unconfirmed entry waits on still waits
    /// for a route ([`RouteHold`]); its acknowledgement wait then restarts
    /// `now`.
    fn held_for_route<M>(&mut self, nwk: &NwkLayer<M>, now: u32) -> bool
    where
        M: MacDriver,
    {
        if self.confirmed {
            return false;
        }
        let destination = ShortAddress::new(self.dst_addr);
        let queued = nwk.holds_frame_for_route(destination);
        self.awaiting_route = match self.awaiting_route {
            _ if queued => RouteHold::Queued,
            RouteHold::Discovery if nwk.route_discovery_active(destination) => RouteHold::Discovery,
            RouteHold::Discovery | RouteHold::None | RouteHold::Queued => RouteHold::None,
        };
        if self.awaiting_route == RouteHold::None {
            return false;
        }
        self.waiting_since_us = now;
        true
    }

    /// How long each transmission of this transaction waits for its ACK.
    #[cfg_attr(
        not(feature = "adaptive-indirect"),
        expect(clippy::unused_self, reason = "only `adaptive-indirect` keeps a wait per transaction")
    )]
    const fn wait_us(&self) -> u32 {
        #[cfg(feature = "adaptive-indirect")]
        {
            self.wait_us
        }
        #[cfg(not(feature = "adaptive-indirect"))]
        {
            APS_ACK_WAIT_DURATION_US
        }
    }
}

/// Everything needed to re-secure an APS data retransmission.
///
/// Only APSDE data registers this context, using `APS_DEFAULT_EXT_NONCE`.
/// R22 security commands never enter the retransmission table.
///
/// R22 §4.4.1.1 derives the CCM* nonce from (source address, frame counter,
/// security control) and requires a frame counter never to be reused with the
/// same key. Re-sending the stored ciphertext therefore repeats a nonce, and
/// any receiver that implements APS replay protection correctly (including
/// this stack, see `security::Context::check_frame_counter_for`) drops every
/// retry — so a secured unicast that lost its first copy could never be
/// acknowledged. Keeping the security context instead lets the retry be
/// encrypted again with the next counter of the *same key-pair entry*, while
/// the APS header — and with it the APS counter the acknowledgement and
/// duplicate rejection are keyed on (R22 §2.2.5.1.1.5) — is byte-identical.
#[derive(Debug, Clone, Copy)]
struct PendingApsSecurity {
    /// Length of the APS header prefix inside `original_frame`.
    header_len: u8,
    /// Key-pair entry (or preconfigured global key) that secured the frame.
    origin:     security::ApsKeyOrigin,
    /// Local IEEE address that forms the CCM* nonce source address.
    src_ieee:   zigbee_types::IeeeAddress,
}

/// Durable-storage handshake of one kind of installed key (the network key,
/// application link keys).
#[derive(Debug, Clone, Copy)]
struct KeyPersistence {
    /// The composition root stores this kind of key durably: for application
    /// link keys, Transport-Key may install one only then.
    enabled: bool,
    /// A newly installed key awaits its durable snapshot.
    pending: bool,
    /// Replay floor held until that snapshot is durable.
    replay:  Option<security::ApsReplayCounter>,
}

impl KeyPersistence {
    /// Not stored durably, nothing pending.
    const fn new() -> Self { Self { enabled: false, pending: false, replay: None } }
}

/// Transmit options of the next acknowledged unicast, reset once it is
/// registered for ACK tracking (or by the caller after the request).
#[derive(Debug, Clone, Copy)]
struct NextAckOptions {
    /// The next acknowledged unicast goes to a sleepy destination (ZRHP
    /// `tx_options` bit5, `adaptive-indirect`).
    #[cfg(feature = "adaptive-indirect")]
    extended_timeout: bool,
    /// The next acknowledged unicast is pinned in the ACK table.
    pin:              bool,
}

impl NextAckOptions {
    /// Neither extended nor pinned.
    const fn new() -> Self {
        Self {
            #[cfg(feature = "adaptive-indirect")]
            extended_timeout: false,
            pin: false,
        }
    }
}

/// Accepted parent Network-Key forwarding change awaiting a durable snapshot.
#[cfg(feature = "router")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkKeyForwardingIntent {
    /// A standard Network-Key descriptor with an all-zero destination.
    Forward(u8),
    /// A later standard/high-security Network-Key transport superseded fanout.
    Stop,
}

/// The APS layer — owns the NWK layer and all APS state.
///
/// Generic over `M: MacDriver` (the hardware abstraction).
// `multiple_inherent_impl` is checked at the type, and each `impl` block
// after the first expects it: the lint has to run here under the default
// lint set as well, or those expectations go unfulfilled.
#[warn(clippy::multiple_inherent_impl)]
pub struct ApsLayer<M: MacDriver> {
    /// Recently confirmed handles retained for durable upper-layer delivery.
    ack_completions: heapless::Vec<ApsAckHandle, APS_ACK_TABLE_SIZE>,
    /// Outbound APS ACK tracking (frames awaiting ACK confirmation).
    ack_table: heapless::Vec<PendingApsAckEntry, APS_ACK_TABLE_SIZE>,
    /// APS Information Base.
    aib: aib::Aib,
    /// Durable storage of application link keys installed by Transport-Key.
    application_key_persistence: KeyPersistence,
    /// APS frame counter (outgoing).
    aps_counter: u8,
    /// Binding table.
    binding_table: binding::Table,
    /// Unicasts without an APS ACK after every retry since the last ACK.
    consecutive_ack_failures: u8,
    /// APS events counted for diagnostics.
    counters: ApsCounters,
    /// APS duplicate rejection table.
    dup_table: [ApsDuplicateEntry; APS_DUP_TABLE_SIZE],
    /// Fragment reassembly buffer for incoming fragmented frames.
    fragment_rx: fragment::Reassembly,
    /// Outgoing fragmented transaction (R22 §2.2.8.4.5.1).
    #[cfg(feature = "fragmentation")]
    fragment_tx: Option<fragment_tx::FragmentTxSession>,
    /// Final APSDE-DATA.confirm of the last fragmented transaction.
    fragment_tx_confirm: Option<apsde::DataConfirm>,
    /// Group table.
    group_table: group::Table,
    /// APS security of the last data frame delivered upward
    /// (`host-passthrough`).
    host_rx: HostRxSecurity,
    /// Deliver every group-addressed data frame, whatever group it is for
    /// ([`Self::set_member_of_all_groups`]).
    member_of_all_groups: bool,
    /// Network-Key forwarding change awaiting a durable snapshot.
    #[cfg(feature = "router")]
    network_key_forwarding_intent: Option<NetworkKeyForwardingIntent>,
    /// Protection that authenticated the most recently installed initial NWK
    /// key.
    network_key_join_method: Option<NetworkKeyJoinMethod>,
    /// Durable storage of a network key installed by Transport-Key.
    network_key_persistence: KeyPersistence,
    /// Transmit options of the next acknowledged unicast.
    next_ack: NextAckOptions,
    /// Identity assigned to the next acknowledged outbound transaction.
    next_ack_generation: u16,
    /// Underlying NWK layer.
    nwk: NwkLayer<M>,
    /// Pending APS ACK to send after processing incoming frame.
    pending_aps_ack: Option<PendingApsAck>,
    /// Verified data-frame replay floor held for an upper-layer durable
    /// mutation.
    pending_data_replay: Option<security::ApsReplayCounter>,
    /// Authenticated Trust Center Remove-Device targeted at this device.
    pending_local_remove_device: bool,
    /// Reception state to undo if the current frame's durable commit aborts.
    pending_rx_rollback: Option<ApsRxRollback>,
    /// Parsed Trust Center / parent security command for the runtime.
    #[cfg(feature = "router")]
    pending_security_indication: Option<apsme::SecurityIndication>,
    /// Its durable upper-layer mutation has not completed yet.
    #[cfg(feature = "router")]
    pending_security_indication_persistence: bool,
    /// APS replay floor held until that upper-layer mutation is durable.
    #[cfg(feature = "router")]
    pending_security_indication_replay: Option<security::ApsReplayCounter>,
    /// Pending APS Tunnel payload to forward without NWK security.
    #[cfg(any(feature = "router", test))]
    pending_tunnel: Option<PendingApsTunnel>,
    /// APS security material.
    security: security::Context,
    /// Counters and last values of the APS security handshakes.
    security_handshake_stats: ApsSecurityHandshakeStats,
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the APS layer's services live in one module each (APSDE, APSME, fragmentation)"
)]
impl<M: MacDriver> ApsLayer<M> {
    /// Abandon the current data frame's durable commit.
    ///
    /// The frame was not durably accepted, so everything reception recorded
    /// for it is undone as well: its duplicate-rejection entry (or its block in
    /// a reassembly session) is removed together with the deferred replay
    /// floor. Otherwise the sender's retransmission — the only way the frame
    /// can still be delivered — would be acknowledged and discarded as a
    /// duplicate.
    #[inline]
    pub fn abort_data_persistence(&mut self) {
        self.pending_data_replay = None;
        match self.pending_rx_rollback.take() {
            Some(ApsRxRollback::Duplicate { src_addr, aps_counter }) => {
                for entry in &mut self.dup_table {
                    if entry.active && entry.src_addr == src_addr && entry.aps_counter == aps_counter {
                        entry.active = false;
                    }
                }
            },
            #[cfg(feature = "fragmentation")]
            Some(ApsRxRollback::FragmentBlock { src_addr, aps_counter, block }) => {
                for entry in &mut self.dup_table {
                    if entry.active
                        && entry.fragment_window.is_some()
                        && entry.src_addr == src_addr
                        && entry.aps_counter == aps_counter
                    {
                        entry.active = false;
                    }
                }
                self.fragment_rx.rollback_block(src_addr, aps_counter, block);
            },
            None => {},
        }
    }

    /// Abandon the network key's durable snapshot: its deferred replay floor
    /// is dropped and persistence is disabled again.
    #[inline]
    pub const fn abort_network_key_persistence(&mut self) { self.network_key_persistence = KeyPersistence::new(); }

    /// The handle of the tracked transaction to `dst_addr` with
    /// `aps_counter`.
    #[cfg(all(test, feature = "router"))]
    pub(crate) fn ack_handle(&self, dst_addr: u16, aps_counter: u8) -> Option<ApsAckHandle> {
        self.ack_table.iter().find_map(|entry| {
            (entry.active && entry.aps_counter == aps_counter && entry.dst_addr == dst_addr)
                .then_some(ApsAckHandle::new(dst_addr, aps_counter, entry.generation))
        })
    }

    /// ACK-table entries a new acknowledged unicast can take without
    /// evicting a transaction that still waits for its ACK.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn ack_slots_free(&self) -> usize {
        let waiting = self.ack_table.iter().filter(|entry| entry.active && !entry.confirmed).count();
        APS_ACK_TABLE_SIZE.saturating_sub(waiting)
    }

    /// Observe an acknowledged unicast without consuming its delivery result.
    #[inline]
    #[must_use = "the status is only read"]
    pub fn ack_status(&self, handle: ApsAckHandle) -> Option<ApsAckStatus> {
        if self.ack_completions.contains(&handle) {
            return Some(ApsAckStatus::Confirmed);
        }
        self.ack_table.iter().find_map(|entry| {
            (entry.active
                && entry.generation == handle.generation
                && entry.aps_counter == handle.aps_counter
                && entry.dst_addr == handle.dst_addr)
                .then_some(if entry.confirmed { ApsAckStatus::Confirmed } else { ApsAckStatus::Pending })
        })
    }

    /// Acknowledgement wait for one transmission to `dst_addr`
    /// (`adaptive-indirect`): `apscAckWaitDuration`, plus
    /// - for a sleepy child of this node, the time its frame stays in the
    ///   indirect queue — a retry is only sent once the previous copy was
    ///   delivered or expired, never queued beside it;
    /// - for another sleepy destination (`set_extended_timeout`), the default
    ///   transaction persistence of its parent (7.68 s).
    ///
    /// Every other destination waits `apscAckWaitDuration`: a retry is never
    /// sent before it has passed (R22 §2.2.8.4.4).
    #[cfg(feature = "adaptive-indirect")]
    fn ack_wait_us(&mut self, dst_addr: u16) -> u32 {
        let extended = mem::take(&mut self.next_ack.extended_timeout);
        let hold_us = match self.nwk.sleepy_child_hold_ms(ShortAddress::new(dst_addr)) {
            Some(hold_ms) => hold_ms.saturating_mul(1_000),
            None if extended => REMOTE_INDIRECT_HOLD_US,
            None => 0,
        };
        APS_ACK_WAIT_DURATION_US.saturating_add(hold_us)
    }

    /// Age the ACK table. Returns frames that need retransmission.
    ///
    /// Retransmission is driven by *elapsed time*, not by call frequency: an
    /// unconfirmed entry is left alone until a full
    /// [`APS_ACK_WAIT_DURATION_US`] has passed since the transmission it is
    /// waiting on (R22 §2.2.5.2.2, `apscAckWaitDuration`). Only then does it
    /// consume one retry and return the original frame bytes together with the
    /// short address the frame was originally addressed to; the wait then
    /// restarts, so every successive retry gets its own full window. When the
    /// retries are exhausted, the entry is deactivated one further window
    /// later.
    ///
    /// This makes the behaviour identical whether the caller runs maintenance
    /// once a second or every few milliseconds. Without it, each maintenance
    /// call burned one retry, so a unicast that requested an acknowledgement
    /// put four copies of the same frame on the air back to back and then gave
    /// up long before any acknowledgement could arrive.
    ///
    /// The destination travels with the frame because an APS retransmission is
    /// a *unicast* repeat of the original transmission (R22 §2.2.5.2.2):
    /// re-sending it to a broadcast address would flood the network with a
    /// frame only one device is expecting, and the acknowledgement it is
    /// waiting for would still never arrive.
    ///
    /// An APS-secured frame is *re-secured*, never replayed: the retry is
    /// encrypted again under the next frame counter of the key-pair entry that
    /// secured the original (R22 §4.4.1.1 forbids reusing a counter, and a
    /// receiver enforcing replay protection drops a repeated one). The APS
    /// header — including the APS counter the acknowledgement is keyed on — is
    /// unchanged, so the transaction semantics are identical. If that key-pair
    /// entry is gone, or its durable counter reservation is exhausted, the
    /// retry is dropped and the entry released rather than sent with stale
    /// security.
    ///
    /// A transmission that waits for a route discovery (the NWK layer holds
    /// a frame for its destination, or the entry was kept while the
    /// discovery runs because the NWK layer could not keep its frame) has not
    /// gone on air: its wait restarts on every call until it has, so the window
    /// counts from the real transmission. When the NWK layer dropped the
    /// frames waiting for that destination without a route
    /// ([`zigbee_nwk::NwkLayer::take_route_wait_failure`]), the entries that
    /// waited fail at once instead of retrying through further discoveries.
    #[inline]
    pub fn age_ack_table(&mut self) -> heapless::Vec<ApsRetransmission, APS_ACK_TABLE_SIZE> {
        let now = self.nwk.mac().monotonic_micros();
        self.fail_transactions_without_route(now);
        let mut due = [false; APS_ACK_TABLE_SIZE];
        for (entry, is_due) in self.ack_table.iter_mut().zip(due.iter_mut()) {
            if !entry.active || entry.held_for_route(&self.nwk, now) {
                continue;
            }
            if entry.confirmed {
                // The transmission is complete. Free the slot here: the table
                // is small (4 entries on a sensor build), and leaving confirmed
                // entries in place would permanently exhaust it after the first
                // handful of acknowledged unicasts, silently dropping ACK
                // tracking for everything sent afterwards.
                entry.active = false;
                entry.original_frame.clear();
                continue;
            }
            // Wrapping subtraction: the monotonic microsecond clock rolls over
            // every ~71.6 minutes, and only the difference matters.
            if now.wrapping_sub(entry.waiting_since_us) < entry.wait_us() {
                continue;
            }
            if entry.retries == 0 {
                log::warn!("[APS] ACK timeout counter={} dst=0x{:04X}", entry.aps_counter, entry.dst_addr);
                entry.active = false;
                entry.original_frame.clear();
                self.consecutive_ack_failures = self.consecutive_ack_failures.saturating_add(1);
                #[cfg(feature = "adaptive-policy")]
                self.nwk.note_delivery_failure();
            } else {
                entry.retries = entry.retries.saturating_sub(1);
                entry.waiting_since_us = now;
                if !entry.original_frame.is_empty() {
                    log::debug!(
                        "[APS] Retransmit counter={} dst=0x{:04X} retries_left={}",
                        entry.aps_counter,
                        entry.dst_addr,
                        entry.retries,
                    );
                    *is_due = true;
                    self.counters.tx_retries = self.counters.tx_retries.wrapping_add(1);
                }
            }
        }

        // Second pass: build the frames. Re-securing needs `&mut self`
        // (a fresh outgoing frame counter and the MAC's AES backend), so it
        // cannot run while the ACK table is borrowed above. At most one frame
        // per ACK-table entry: the list has the table's capacity.
        let mut retransmit = heapless::Vec::<ApsRetransmission, APS_ACK_TABLE_SIZE>::new();
        for (index, is_due) in due.into_iter().enumerate() {
            let Some(entry) = self.ack_table.get(index).filter(|_| is_due) else {
                continue;
            };
            let dst_addr = ShortAddress::new(entry.dst_addr);
            let Some(security) = entry.security else {
                let frame = entry.original_frame.clone();
                retransmit.push(ApsRetransmission { dst_addr, frame }).unwrap_or_else(drop);
                continue;
            };
            let plaintext = entry.original_frame.clone();
            let Some(frame) = self.resecure_retransmission(&security, &plaintext) else {
                if let Some(dropped) = self.ack_table.get_mut(index) {
                    log::error!(
                        "[APS] Cannot re-secure retransmission counter={} dst=0x{:04X}; dropping",
                        dropped.aps_counter,
                        dropped.dst_addr,
                    );
                    dropped.active = false;
                    dropped.original_frame.clear();
                }
                continue;
            };
            retransmit.push(ApsRetransmission { dst_addr, frame }).unwrap_or_else(drop);
        }

        // Fragmented transaction: run its acknowledgement timer and hand out
        // due blocks in the remaining capacity, so a maintenance loop that
        // only sends what this returns also drives fragmentation.
        #[cfg(feature = "fragmentation")]
        {
            self.poll_fragment_tx_timeout();
            while !retransmit.is_full() {
                let Some((dst_addr, _, _, frame)) = self.next_due_fragment() else {
                    break;
                };
                // Not full, checked above.
                retransmit.push(ApsRetransmission { dst_addr, frame }).unwrap_or_else(drop);
            }
        }
        retransmit
    }

    /// Expire duplicate-rejection entries — and stale fragment reassembly
    /// sessions — by elapsed time.
    ///
    /// Timing is read from the platform monotonic clock
    /// ([`zigbee_mac::PlatformServices::monotonic_micros`], the same base as
    /// the ACK table), so the call frequency no longer matters: entries expire
    /// after `apsDuplicateRejectionTimeout` milliseconds whether this runs
    /// every 10 ms or every few seconds. Lookups apply the same deadline, so
    /// calling this only reclaims slots early.
    #[inline]
    pub fn age_dup_table(&mut self) {
        let now = self.nwk.mac().monotonic_micros();
        let timeout = self.duplicate_rejection_timeout_us();
        for entry in &mut self.dup_table {
            if entry.active && !Self::dup_entry_live(entry, now, timeout) {
                entry.active = false;
            }
        }
        #[cfg(feature = "fragmentation")]
        self.fragment_rx.expire(now);
    }

    /// Reference to the APS Information Base.
    #[inline]
    #[must_use = "the AIB is only read"]
    pub const fn aib(&self) -> &aib::Aib { &self.aib }

    /// Mutable reference to the APS Information Base.
    #[inline]
    pub const fn aib_mut(&mut self) -> &mut aib::Aib { &mut self.aib }

    /// Whether a newly installed application link key awaits its durable
    /// snapshot.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn application_key_persistence_pending(&self) -> bool { self.application_key_persistence.pending }

    /// Whether unfragmented unicasts wait for their acknowledgement and no
    /// fragmented transmission is in progress.
    #[inline]
    #[must_use = "the flag is only read"]
    pub fn awaits_unicast_ack_only(&self) -> bool {
        #[cfg(feature = "fragmentation")]
        if self.fragment_tx.is_some() {
            return false;
        }
        self.unicast_ack_pending()
    }

    /// Reference to the binding table.
    #[inline]
    #[must_use = "the table is only read"]
    pub const fn binding_table(&self) -> &binding::Table { &self.binding_table }

    /// Mutable reference to the binding table.
    #[inline]
    pub const fn binding_table_mut(&mut self) -> &mut binding::Table { &mut self.binding_table }

    /// Cancel every outbound ACK transaction and invalidate all outstanding
    /// handles. The generation counter deliberately continues across resets,
    /// so a later reuse of the same APS counter cannot match an old handle.
    #[inline]
    pub fn cancel_all_ack_tracking(&mut self) {
        for entry in &mut self.ack_table {
            entry.active = false;
            entry.original_frame.clear();
        }
        self.ack_completions.clear();
    }

    /// Forget accumulated end-to-end failures, e.g. after other evidence
    /// that the network delivers (an authenticated inbound frame, a rejoin).
    #[inline]
    pub const fn clear_ack_failures(&mut self) { self.consecutive_ack_failures = 0; }

    /// Release ACK tracking after an upper-layer durable transaction records
    /// the delivery outcome.
    #[inline]
    pub fn clear_ack_status(&mut self, handle: ApsAckHandle) {
        if let Some(index) = self.ack_completions.iter().position(|completed| *completed == handle) {
            self.ack_completions.swap_remove(index);
        }
        if let Some(entry) = self.ack_table.iter_mut().find(|entry| {
            entry.active
                && entry.generation == handle.generation
                && entry.aps_counter == handle.aps_counter
                && entry.dst_addr == handle.dst_addr
        }) {
            entry.active = false;
            entry.original_frame.clear();
        }
    }

    /// Clear [`Self::counters`].
    #[inline]
    pub fn clear_counters(&mut self) { self.counters = ApsCounters::default(); }

    /// Apply the application link key's deferred replay floor once the key is
    /// durably stored.
    #[inline]
    pub fn complete_application_key_persistence(&mut self) {
        if let Some(replay) = self.application_key_persistence.replay.take() {
            self.security.commit_replay_counter(replay);
        }
        self.application_key_persistence.pending = false;
    }

    /// Apply the live floor only after the caller has committed the data-frame
    /// side effect and this replay counter. Does not release the pending ACK.
    #[inline]
    pub fn complete_data_persistence(&mut self) {
        if let Some(replay) = self.pending_data_replay.take() {
            self.security.commit_replay_counter(replay);
        }
        self.pending_rx_rollback = None;
    }

    /// Complete only after the key and forwarding intent are durably stored.
    #[cfg(feature = "router")]
    #[inline]
    pub const fn complete_network_key_forwarding_checkpoint(&mut self) { self.network_key_forwarding_intent = None; }

    /// Apply the network key's deferred replay floor once the key is durably
    /// stored, and disable persistence again.
    #[inline]
    pub fn complete_network_key_persistence(&mut self) {
        if let Some(replay) = self.network_key_persistence.replay.take() {
            self.security.commit_replay_counter(replay);
        }
        self.network_key_persistence.pending = false;
        self.network_key_persistence.enabled = false;
    }

    /// Deliver an incoming APS ACK. Returns true if matched a pending request.
    ///
    /// This entry point carries no security information, so it only
    /// completes transmissions that were not APS-secured; the receive path
    /// uses `confirm_ack_with_security`.
    #[inline]
    pub fn confirm_ack(&mut self, src_addr: u16, aps_counter: u8) -> bool {
        self.confirm_ack_with_security(src_addr, aps_counter, false)
    }

    /// Deliver an incoming APS ACK whose APS security state is known.
    ///
    /// An APS-secured transmission is only completed by an APS-secured ACK:
    /// a device holding just the network key could otherwise forge the
    /// acknowledgement and suppress the retries of a link-key-protected
    /// frame.
    pub(crate) fn confirm_ack_with_security(&mut self, src_addr: u16, aps_counter: u8, aps_secured_ack: bool) -> bool {
        let Some(entry) = self.ack_table.iter_mut().find(|entry| {
            entry.active && entry.aps_counter == aps_counter && entry.dst_addr == src_addr && !entry.confirmed
        }) else {
            return false;
        };
        if entry.security.is_some() && !aps_secured_ack {
            log::warn!("[APS] ignoring unsecured ACK for APS-secured counter={aps_counter} from 0x{src_addr:04X}");
            return false;
        }
        entry.confirmed = true;
        self.consecutive_ack_failures = 0;
        let handle = ApsAckHandle::new(src_addr, aps_counter, entry.generation);
        if !self.ack_completions.contains(&handle)
            && let Err(newest) = self.ack_completions.push(handle)
        {
            // Full: the oldest completion makes room for the newest.
            self.ack_completions.rotate_left(1);
            if let Some(last) = self.ack_completions.last_mut() {
                *last = newest;
            }
        }
        log::debug!("[APS] ACK confirmed counter={aps_counter} from 0x{src_addr:04X}");
        true
    }

    /// Acknowledged unicasts that failed end to end (no APS ACK after every
    /// retry) since the last APS ACK arrived or [`Self::clear_ack_failures`].
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn consecutive_ack_failures(&self) -> u8 { self.consecutive_ack_failures }

    /// The APS events counted since the layer was built (or the counts last
    /// cleared, [`Self::clear_counters`]).
    #[inline]
    pub const fn counters(&self) -> ApsCounters { self.counters }

    /// Whether `entry` holds a transaction accepted less than `timeout_us`
    /// before `now`.
    const fn dup_entry_live(entry: &ApsDuplicateEntry, now: u32, timeout_us: u32) -> bool {
        entry.active && now.wrapping_sub(entry.accepted_at_us) < timeout_us
    }

    /// `apsDuplicateRejectionTimeout` in microseconds of the monotonic clock.
    const fn duplicate_rejection_timeout_us(&self) -> u32 {
        u32::from(self.aib.aps_duplicate_rejection_timeout).saturating_mul(1000)
    }

    /// The unpinned ACK-table entry a new transaction evicts when the table
    /// is full, with how long it has waited: the longest-waiting one.
    #[cfg(not(feature = "adaptive-indirect"))]
    fn eviction_victim(&self, now: u32) -> Option<(usize, u32)> {
        let mut victim: Option<(usize, u32)> = None;
        for (index, entry) in self.ack_table.iter().enumerate() {
            if entry.pinned {
                continue;
            }
            let waited = now.wrapping_sub(entry.waiting_since_us);
            if victim.is_none_or(|(_, longest)| waited > longest) {
                victim = Some((index, waited));
            }
        }
        victim
    }

    /// The unpinned ACK-table entry a new transaction evicts when the table
    /// is full, with how long it has waited (`adaptive-indirect`).
    ///
    /// Waits differ per destination: the entry closest to its own deadline is
    /// evicted, so a long wait for a sleepy child is not always the first
    /// victim of a burst of mains-powered traffic.
    #[cfg(feature = "adaptive-indirect")]
    fn eviction_victim(&self, now: u32) -> Option<(usize, u32)> {
        let mut victim: Option<(usize, u32)> = None;
        let mut closest = u32::MAX;
        for (index, entry) in self.ack_table.iter().enumerate() {
            if entry.pinned {
                continue;
            }
            let waited = now.wrapping_sub(entry.waiting_since_us);
            let remaining = entry.wait_us().saturating_sub(waited);
            if victim.is_none() || remaining < closest {
                closest = remaining;
                victim = Some((index, waited));
            }
        }
        victim
    }

    /// Fail at once the acknowledged unicasts that waited for a route the
    /// NWK layer dropped their frames without
    /// ([`zigbee_nwk::NwkLayer::take_route_wait_failure`]): the entry runs
    /// out of retries `now`.
    fn fail_transactions_without_route(&mut self, now: u32) {
        while let Some(failed) = self.nwk.take_route_wait_failure() {
            for entry in self.ack_table.iter_mut().filter(|entry| {
                entry.active
                    && !entry.confirmed
                    && entry.awaiting_route != RouteHold::None
                    && entry.dst_addr == failed.get()
            }) {
                log::info!("[APS] No route to 0x{:04X}: counter={} fails", entry.dst_addr, entry.aps_counter);
                entry.awaiting_route = RouteHold::None;
                entry.retries = 0;
                entry.waiting_since_us = now.wrapping_sub(entry.wait_us());
            }
        }
    }

    /// Look up a live duplicate-rejection entry.
    ///
    /// `fragmented` selects the transaction kind: an unfragmented frame and a
    /// fragmented transaction never match each other's entries.
    fn find_duplicate(&self, src_addr: u16, aps_counter: u8, fragmented: bool) -> Option<usize> {
        let now = self.nwk.mac().monotonic_micros();
        let timeout = self.duplicate_rejection_timeout_us();
        self.dup_table.iter().position(|entry| {
            Self::dup_entry_live(entry, now, timeout)
                && entry.src_addr == src_addr
                && entry.aps_counter == aps_counter
                && entry.fragment_window.is_some() == fragmented
        })
    }

    /// Reference to the fragment reassembly buffer.
    #[inline]
    #[must_use = "the reassembly state is only read"]
    pub const fn fragment_rx(&self) -> &fragment::Reassembly { &self.fragment_rx }

    /// Mutable reference to the fragment reassembly buffer.
    #[inline]
    pub const fn fragment_rx_mut(&mut self) -> &mut fragment::Reassembly { &mut self.fragment_rx }

    /// Local endpoints that are members of `group_address`
    /// (R22 §2.2.4.1.2), in group-table order; empty when none.
    ///
    /// A group-addressed [`apsde::DataIndication`] reports destination
    /// endpoint `0xFF`; the receiver must hand the ASDU to each endpoint
    /// returned here (and only those).
    #[inline]
    #[must_use = "the endpoints are only read"]
    pub fn group_member_endpoints(&self, group_address: u16) -> &[u8] {
        self.group_table.find(group_address).map_or(&[], |group| group.endpoint_list.as_slice())
    }

    /// Reference to the group table.
    #[inline]
    #[must_use = "the table is only read"]
    pub const fn group_table(&self) -> &group::Table { &self.group_table }

    /// Mutable reference to the group table.
    #[inline]
    pub const fn group_table_mut(&mut self) -> &mut group::Table { &mut self.group_table }

    /// Whether an outbound unicast still needs its peer's acknowledgement.
    #[inline]
    #[must_use = "the flag is only read"]
    pub fn has_pending_ack(&self) -> bool {
        #[cfg(feature = "fragmentation")]
        if self.fragment_tx.is_some() {
            return true;
        }
        self.unicast_ack_pending()
    }

    /// Check if an unfragmented APS frame is a duplicate. Returns true if
    /// duplicate. If not a duplicate, records it in the table.
    ///
    /// An entry stays live for `apsDuplicateRejectionTimeout` milliseconds of
    /// the platform monotonic clock (R22 §2.2.8.4.2).
    #[inline]
    pub fn is_aps_duplicate(&mut self, src_addr: u16, aps_counter: u8) -> bool {
        if self.find_duplicate(src_addr, aps_counter, false).is_some() {
            return true;
        }
        self.record_duplicate(src_addr, aps_counter, None);
        false
    }

    /// Whether an unfragmented transaction (`src_addr`, `aps_counter`) is
    /// in the duplicate-rejection table, without recording it.
    #[inline]
    #[must_use = "the table is only read"]
    pub fn is_known_duplicate(&self, src_addr: u16, aps_counter: u8) -> bool {
        self.find_duplicate(src_addr, aps_counter, false).is_some()
    }

    /// The ACK entry at `registered` (just registered) belongs to a frame the
    /// NWK layer refused while a route discovery for its destination runs: it
    /// waits for the discovery's end before its acknowledgement wait
    /// starts, and its retransmission then takes the route found.
    pub(crate) fn keep_ack_for_route_discovery(&mut self, registered: Option<usize>) {
        if let Some(entry) = registered.and_then(|index| self.ack_table.get_mut(index)) {
            entry.awaiting_route = RouteHold::Discovery;
        }
    }

    /// Every group-addressed data frame is delivered upward
    /// ([`Self::set_member_of_all_groups`]).
    #[inline]
    #[must_use = "the setting is only read"]
    pub const fn member_of_all_groups(&self) -> bool { self.member_of_all_groups }

    /// Inspect a received forwarding change without authorizing transmission.
    #[cfg(feature = "router")]
    #[inline]
    #[must_use = "the intent is only read"]
    pub const fn network_key_forwarding_intent(&self) -> Option<NetworkKeyForwardingIntent> {
        self.network_key_forwarding_intent
    }

    /// Whether a newly installed network key awaits its durable snapshot.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn network_key_persistence_pending(&self) -> bool { self.network_key_persistence.pending }

    /// Create a new APS layer wrapping the given NWK layer.
    #[inline(never)]
    #[must_use = "the layer is only built"]
    pub fn new(nwk: NwkLayer<M>) -> Self {
        Self {
            ack_completions: heapless::Vec::new(),
            ack_table: heapless::Vec::new(),
            aib: aib::Aib::new(),
            application_key_persistence: KeyPersistence::new(),
            aps_counter: 0,
            binding_table: binding::Table::new(),
            consecutive_ack_failures: 0,
            counters: ApsCounters::default(),
            dup_table: [ApsDuplicateEntry::empty(); APS_DUP_TABLE_SIZE],
            fragment_rx: fragment::Reassembly::new(),
            #[cfg(feature = "fragmentation")]
            fragment_tx: None,
            fragment_tx_confirm: None,
            group_table: group::Table::new(),
            host_rx: HostRxSecurity::new(),
            member_of_all_groups: false,
            #[cfg(feature = "router")]
            network_key_forwarding_intent: None,
            network_key_join_method: None,
            network_key_persistence: KeyPersistence::new(),
            next_ack: NextAckOptions::new(),
            next_ack_generation: 1,
            nwk,
            pending_aps_ack: None,
            pending_data_replay: None,
            pending_local_remove_device: false,
            pending_rx_rollback: None,
            #[cfg(feature = "router")]
            pending_security_indication: None,
            #[cfg(feature = "router")]
            pending_security_indication_persistence: false,
            #[cfg(feature = "router")]
            pending_security_indication_replay: None,
            #[cfg(any(feature = "router", test))]
            pending_tunnel: None,
            security: security::Context::new(),
            security_handshake_stats: ApsSecurityHandshakeStats::default(),
        }
    }

    /// Get the next APS counter value (wrapping).
    #[inline]
    pub const fn next_aps_counter(&mut self) -> u8 {
        let counter = self.aps_counter;
        self.aps_counter = self.aps_counter.wrapping_add(1);
        counter
    }

    /// Reference to the underlying NWK layer.
    #[inline]
    #[must_use = "the NWK layer is only read"]
    pub const fn nwk(&self) -> &NwkLayer<M> { &self.nwk }

    /// Mutable reference to the underlying NWK layer.
    #[inline]
    pub const fn nwk_mut(&mut self) -> &mut NwkLayer<M> { &mut self.nwk }

    /// The replay floor held until the application link key is durable.
    #[inline]
    #[must_use = "the replay floor is only read"]
    pub const fn pending_application_key_replay(&self) -> Option<security::ApsReplayCounter> {
        self.application_key_persistence.replay
    }

    /// The replay floor held until the data frame's upper-layer mutation is
    /// durable.
    #[inline]
    #[must_use = "the replay floor is only read"]
    pub const fn pending_data_replay(&self) -> Option<security::ApsReplayCounter> { self.pending_data_replay }

    /// The replay floor held until the network key is durable.
    #[inline]
    #[must_use = "the replay floor is only read"]
    pub const fn pending_network_key_replay(&self) -> Option<security::ApsReplayCounter> {
        self.network_key_persistence.replay
    }

    /// Record an accepted transaction in the duplicate-rejection table,
    /// reusing an expired slot first and otherwise the oldest one.
    fn record_duplicate(&mut self, src_addr: u16, aps_counter: u8, fragment_window: Option<u8>) {
        let now = self.nwk.mac().monotonic_micros();
        let timeout = self.duplicate_rejection_timeout_us();
        let mut best: Option<(usize, u32)> = None;
        for (index, entry) in self.dup_table.iter().enumerate() {
            if !Self::dup_entry_live(entry, now, timeout) {
                best = Some((index, u32::MAX));
                break;
            }
            let waited = now.wrapping_sub(entry.accepted_at_us);
            if best.is_none_or(|(_, oldest)| waited >= oldest) {
                best = Some((index, waited));
            }
        }
        if let Some((index, _)) = best
            && let Some(slot) = self.dup_table.get_mut(index)
        {
            *slot = ApsDuplicateEntry { accepted_at_us: now, active: true, aps_counter, fragment_window, src_addr };
        }
    }

    /// Register an outbound frame for ACK tracking.
    ///
    /// The acknowledgement wait starts now: the entry records the monotonic
    /// timestamp of this transmission, and [`Self::age_ack_table`] refuses to
    /// retransmit until a full [`APS_ACK_WAIT_DURATION_US`] has elapsed since
    /// it.
    ///
    /// Returns the slot index. When every slot is occupied by a transmission
    /// still inside its acknowledgement window, the longest-waiting entry is
    /// reused (and logged) so the newest transmission is always the one that
    /// keeps its retries.
    #[inline]
    pub fn register_ack_pending(&mut self, aps_counter: u8, dst_addr: u16, frame_bytes: &[u8]) -> Option<usize> {
        self.register_ack_pending_inner(aps_counter, dst_addr, frame_bytes, None)
    }

    /// Register an outbound frame for ACK tracking, with the APS security
    /// context of its transmission when it was secured.
    fn register_ack_pending_inner(
        &mut self,
        aps_counter: u8,
        dst_addr: u16,
        frame_bytes: &[u8],
        security: Option<PendingApsSecurity>,
    ) -> Option<usize> {
        let generation = self.next_ack_generation;
        self.next_ack_generation = self.next_ack_generation.wrapping_add(1);
        if self.next_ack_generation == 0 {
            self.next_ack_generation = 1;
        }
        let now = self.nwk.mac().monotonic_micros();
        let awaiting_route = if self.nwk.holds_frame_for_route(ShortAddress::new(dst_addr)) {
            RouteHold::Queued
        } else {
            RouteHold::None
        };
        let entry = PendingApsAckEntry {
            active: true,
            aps_counter,
            awaiting_route,
            confirmed: false,
            dst_addr,
            generation,
            // A frame beyond the buffer is tracked without retransmission.
            original_frame: heapless::Vec::from_slice(frame_bytes).unwrap_or_default(),
            pinned: self.next_ack.pin,
            retries: APS_ACK_RETRIES,
            security,
            #[cfg(feature = "adaptive-indirect")]
            wait_us: self.ack_wait_us(dst_addr),
            waiting_since_us: now,
        };
        // Reuse an inactive slot, or one whose transaction is acknowledged:
        // its handle stays answerable through `ack_completions`.
        let reusable = self.ack_table.iter().position(|slot| !slot.active || slot.confirmed);
        if let Some(index) = reusable
            && let Some(slot) = self.ack_table.get_mut(index)
        {
            *slot = entry;
            return Some(index);
        }
        // No inactive slot — try to push a new entry
        let index = self.ack_table.len();
        let Err(unplaced) = self.ack_table.push(entry) else {
            return Some(index);
        };

        // Every slot is occupied by a transmission still inside its
        // acknowledgement window. Entries now live for up to four
        // `apscAckWaitDuration` windows instead of a handful of maintenance
        // calls, so a burst — a ZDO interview answers several unicast requests
        // in a row, and each one asks for an acknowledgement — can legitimately
        // fill a 4-slot sensor table. Reuse the entry that has been waiting
        // longest: it is the closest to timing out anyway, and dropping
        // tracking for the *newest* frame would silently disable retries for
        // exactly the traffic in flight.
        //
        // A pinned entry (a host's transaction) is never the victim: its
        // host would be told NOT_DELIVERED for a frame that may still be
        // delivered. Hosts are admitted against `ack_slots_free`, so this
        // only leaves the stack's own frame untracked when every entry is
        // pinned.
        let Some((victim, waited)) = self.eviction_victim(now) else {
            log::warn!("[APS] ACK tracking table full, cannot track counter={aps_counter}");
            return None;
        };
        let slot = self.ack_table.get_mut(victim)?;
        log::warn!(
            "[APS] ACK table full — evicting counter={} (waited {} us) for counter={}",
            slot.aps_counter,
            waited,
            aps_counter,
        );
        *slot = unplaced;
        Some(victim)
    }

    /// Register an APS-secured outbound frame for ACK tracking.
    ///
    /// `plaintext_frame` is the APS header followed by the *unencrypted*
    /// payload; `security` records the key-pair entry, nonce source and
    /// security-control byte the frame went out with, so
    /// [`Self::age_ack_table`] can encrypt each retry again under a fresh
    /// frame counter instead of replaying the original ciphertext.
    pub(crate) fn register_secured_ack_pending(
        &mut self,
        aps_counter: u8,
        dst_addr: u16,
        plaintext_frame: &[u8],
        security: PendingApsSecurity,
    ) -> Option<usize> {
        self.register_ack_pending_inner(aps_counter, dst_addr, plaintext_frame, Some(security))
    }

    /// Request TC-local fanout of its staged zero-destination update.
    ///
    /// The runtime must checkpoint this intent with the key before sending.
    ///
    /// # Errors
    ///
    /// [`ApsStatus::InvalidParameter`] unless this node is the coordinator
    /// acting as its own Trust Center with a staged network key of sequence
    /// number `sequence`.
    #[cfg(feature = "router")]
    #[inline]
    pub fn request_network_key_forwarding(&mut self, sequence: u8) -> Result<(), ApsStatus> {
        if self.nwk.device_type() != zigbee_nwk::DeviceType::Coordinator
            || self.aib.aps_trust_center_address != self.nwk.nib().ieee_address
            || self.nwk.security().staged_key().is_none_or(|key| key.seq_number != sequence)
        {
            return Err(ApsStatus::InvalidParameter);
        }
        self.network_key_forwarding_intent = Some(NetworkKeyForwardingIntent::Forward(sequence));
        Ok(())
    }

    /// Reference to APS security state.
    #[inline]
    #[must_use = "the security state is only read"]
    pub const fn security(&self) -> &security::Context { &self.security }

    /// Counters and last values of the APS security handshakes.
    #[inline]
    #[must_use = "the statistics are only read"]
    pub const fn security_handshake_stats(&self) -> ApsSecurityHandshakeStats { self.security_handshake_stats }

    /// Mutable reference to APS security state.
    #[inline]
    pub const fn security_mut(&mut self) -> &mut security::Context { &mut self.security }

    /// Enable or disable application-link-key installation by Transport-Key.
    ///
    /// It is disabled by default. A composition root enables it only when it
    /// owns durable APS key-table storage.
    #[inline]
    pub const fn set_application_link_key_installation_enabled(&mut self, enabled: bool) {
        self.application_key_persistence.enabled = enabled;
    }

    /// Set the APS counter of the next frame (a random start at boot,
    /// `zigbee-runtime` `seed_sequence_numbers`).
    #[inline]
    pub const fn set_aps_counter(&mut self, value: u8) { self.aps_counter = value; }

    /// Mark the next acknowledged unicast as addressed to a sleepy
    /// destination (ZRHP `tx_options` bit5); cleared once it is registered.
    #[cfg(feature = "adaptive-indirect")]
    #[inline]
    pub const fn set_extended_timeout(&mut self, extended: bool) { self.next_ack.extended_timeout = extended; }

    /// Deliver every group-addressed data frame upward (`true`), whatever
    /// group it is for, instead of only those for a group a local endpoint
    /// is a member of (R22 §2.2.4.1.2, `false`, the default). A network
    /// co-processor sets it when its host keeps the group memberships itself
    /// (bellows' `MEMBER_OF_ALL_GROUPS`); the frames of a group no endpoint
    /// is a member of reach the broadcast endpoint, as every group frame does.
    #[inline]
    pub const fn set_member_of_all_groups(&mut self, all: bool) { self.member_of_all_groups = all; }

    /// Enable or disable the durable snapshot of a network key installed by
    /// Transport-Key; disabling drops a pending one and its replay floor.
    #[inline]
    pub const fn set_network_key_persistence_enabled(&mut self, enabled: bool) {
        self.network_key_persistence.enabled = enabled;
        if !enabled {
            self.network_key_persistence.pending = false;
            self.network_key_persistence.replay = None;
        }
    }

    /// Pin the next acknowledged unicast's ACK-table entry (`true`) so no
    /// later transaction evicts it; the caller resets it after the
    /// APSDE-DATA.request, as with `set_extended_timeout`. A host interface
    /// sets it for the host's own acknowledged unicasts.
    #[inline]
    pub const fn set_pin_next_ack(&mut self, pin: bool) { self.next_ack.pin = pin; }

    /// Check if a specific APS counter has been ACK'd. Clears the slot if
    /// confirmed.
    #[inline]
    pub fn take_ack_status(&mut self, aps_counter: u8) -> Option<bool> {
        let entry = self.ack_table.iter_mut().find(|entry| entry.active && entry.aps_counter == aps_counter)?;
        entry.active = false;
        Some(entry.confirmed)
    }

    /// Final APSDE-DATA.confirm of a fragmented transaction (R22
    /// §2.2.8.4.5.1): `SUCCESS` once every block was acknowledged, `NO_ACK`
    /// after `apscMaxFrameRetries` unanswered retries, `SECURITY_FAIL` if a
    /// block could not be secured. `None` while the transaction is in flight
    /// or when none was started. Taking the result clears it.
    #[inline]
    pub const fn take_fragmented_tx_confirm(&mut self) -> Option<apsde::DataConfirm> { self.fragment_tx_confirm.take() }

    /// Take an authenticated Remove-Device command addressed to this node.
    #[inline]
    pub fn take_local_remove_device(&mut self) -> bool { mem::take(&mut self.pending_local_remove_device) }

    /// Take the link-key regime recorded by the initial Network-Key transport.
    #[inline]
    pub const fn take_network_key_join_method(&mut self) -> Option<NetworkKeyJoinMethod> {
        self.network_key_join_method.take()
    }

    /// Whether an unfragmented unicast still waits for its acknowledgement.
    fn unicast_ack_pending(&self) -> bool { self.ack_table.iter().any(|entry| entry.active && !entry.confirmed) }

    /// Construct an APS layer directly into caller-provided storage.
    ///
    /// The tables are built one at a time ([`zigbee_types::init_field`]), so
    /// no table leaves a temporary in this frame.
    ///
    /// # Safety
    /// `slot` must point to valid, properly aligned, uninitialized storage for
    /// `Self`.
    #[inline(never)]
    pub unsafe fn write_into(slot: *mut Self, mac: M, device_type: zigbee_nwk::DeviceType) {
        /// Writes the value `$value` into the field `$field` of `slot`.
        macro_rules! write_field {
            ($field:ident, $value:expr) => {{
                let field = field_ptr(slot, offset_of!(Self, $field), |layer: &Self| &layer.$field);
                // SAFETY: `slot` is valid, aligned storage for `Self` (the
                // caller's contract), so `field` is valid and aligned for a
                // write of the field's type.
                unsafe { field.write($value) }
            }};
        }
        /// Builds the field `$field` of `slot` in place with `$make`.
        macro_rules! init_field {
            ($field:ident, $make:expr) => {{
                let field = field_ptr(slot, offset_of!(Self, $field), |layer: &Self| &layer.$field);
                // SAFETY: `slot` is valid, aligned storage for `Self` (the
                // caller's contract), so `field` is valid and aligned.
                unsafe { init_field(field, $make) }
            }};
        }

        write_field!(ack_completions, heapless::Vec::new());
        init_field!(ack_table, heapless::Vec::new);
        write_field!(aib, aib::Aib::new());
        write_field!(application_key_persistence, KeyPersistence::new());
        write_field!(aps_counter, 0);
        write_field!(binding_table, binding::Table::new());
        write_field!(consecutive_ack_failures, 0);
        write_field!(counters, ApsCounters::default());
        write_field!(dup_table, [ApsDuplicateEntry::empty(); APS_DUP_TABLE_SIZE]);
        init_field!(fragment_rx, fragment::Reassembly::new);
        #[cfg(feature = "fragmentation")]
        write_field!(fragment_tx, None);
        write_field!(fragment_tx_confirm, None);
        write_field!(group_table, group::Table::new());
        write_field!(host_rx, HostRxSecurity::new());
        write_field!(member_of_all_groups, false);
        #[cfg(feature = "router")]
        write_field!(network_key_forwarding_intent, None);
        write_field!(network_key_join_method, None);
        write_field!(network_key_persistence, KeyPersistence::new());
        write_field!(next_ack, NextAckOptions::new());
        write_field!(next_ack_generation, 1);
        let nwk = field_ptr(slot, offset_of!(Self, nwk), |layer: &Self| &layer.nwk);
        // SAFETY: `slot` is valid, aligned storage for `Self` (the caller's
        // contract), so `nwk` is valid, aligned storage for the NWK layer.
        unsafe { NwkLayer::write_into(nwk, mac, device_type) }
        write_field!(pending_aps_ack, None);
        write_field!(pending_data_replay, None);
        write_field!(pending_local_remove_device, false);
        write_field!(pending_rx_rollback, None);
        #[cfg(feature = "router")]
        write_field!(pending_security_indication, None);
        #[cfg(feature = "router")]
        write_field!(pending_security_indication_persistence, false);
        #[cfg(feature = "router")]
        write_field!(pending_security_indication_replay, None);
        #[cfg(any(feature = "router", test))]
        write_field!(pending_tunnel, None);
        init_field!(security, security::Context::new);
        write_field!(security_handshake_stats, ApsSecurityHandshakeStats::default());
    }
}

/// APS security of a received data frame (`host-passthrough`).
#[cfg(feature = "host-passthrough")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApsRxSecurity {
    /// The frame was APS-secured (decrypted with a link key), independently
    /// of NWK security.
    pub aps_secured: bool,
    /// The link key that secured it.
    pub key_source:  ApsRxKeySource,
}

#[cfg(feature = "host-passthrough")]
impl ApsRxSecurity {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(aps_secured: bool, key_source: ApsRxKeySource) -> Self { Self { aps_secured, key_source } }
}

/// Link key of an APS-secured data frame (ZRHP `key_source`).
#[cfg(feature = "host-passthrough")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApsRxKeySource {
    /// Not APS-secured.
    #[default]
    None              = 0,
    /// A preconfigured global link key (the well-known Trust Center link
    /// key or the distributed-security global key).
    GlobalTrustCenter = 1,
    /// A unique (key-pair entry) Trust Center link key.
    UniqueTrustCenter = 2,
    /// An application link key.
    Application       = 3,
}

#[cfg(feature = "host-passthrough")]
impl ApsRxKeySource {
    /// Classify the key that verified a frame.
    #[inline]
    #[must_use = "the key source is only classified"]
    pub const fn from_origin(origin: Option<security::ApsKeyOrigin>, used_default_key: bool) -> Self {
        match origin {
            None => Self::None,
            Some(_) if used_default_key => Self::GlobalTrustCenter,
            Some(security::ApsKeyOrigin::PreconfiguredGlobal | security::ApsKeyOrigin::DistributedGlobal) => {
                Self::GlobalTrustCenter
            },
            Some(security::ApsKeyOrigin::KeyPair {
                key_type: security::ApsKeyType::ApplicationLinkKey,
                partner: _,
            }) => Self::Application,
            Some(security::ApsKeyOrigin::KeyPair { partner: _, key_type: _ }) => Self::UniqueTrustCenter,
        }
    }
}

#[cfg(feature = "host-passthrough")]
impl From<ApsRxKeySource> for u8 {
    /// The ZRHP `key_source` code.
    #[inline]
    fn from(source: ApsRxKeySource) -> Self {
        match source {
            ApsRxKeySource::None => 0,
            ApsRxKeySource::GlobalTrustCenter => 1,
            ApsRxKeySource::UniqueTrustCenter => 2,
            ApsRxKeySource::Application => 3,
        }
    }
}

/// Per-layer `host-passthrough` receive metadata; zero-sized without it.
#[derive(Clone, Copy)]
struct HostRxSecurity {
    /// APS security of the last data frame delivered upward.
    #[cfg(feature = "host-passthrough")]
    last: ApsRxSecurity,
}

impl HostRxSecurity {
    /// Nothing received yet.
    const fn new() -> Self {
        Self {
            #[cfg(feature = "host-passthrough")]
            last:                                      ApsRxSecurity {
                aps_secured: false,
                key_source:  ApsRxKeySource::None,
            },
        }
    }
}

/// Network co-processor surface (`host-passthrough`).
#[cfg(feature = "host-passthrough")]
#[expect(
    clippy::multiple_inherent_impl,
    reason = "the APS layer's services live in one module each (APSDE, APSME, fragmentation)"
)]
impl<M: MacDriver> ApsLayer<M> {
    /// Handle of the acknowledged unicast registered by the last
    /// [`Self::apsde_data_request`] with `ack_request`, while it is tracked.
    ///
    /// Poll it with [`Self::ack_status`]: `Confirmed` once the APS ACK
    /// arrived, `Pending` while retries remain, and `None` once the
    /// transaction ended without an ACK (retries exhausted, tracking evicted
    /// by a newer transaction, or cancelled). Release a confirmed handle with
    /// [`Self::clear_ack_status`].
    #[inline]
    #[must_use = "the handle is only read"]
    pub fn last_ack_handle(&self) -> Option<ApsAckHandle> {
        let generation = match self.next_ack_generation {
            1 => u16::MAX,
            next => next.wrapping_sub(1),
        };
        self.ack_table.iter().find_map(|entry| {
            (entry.active && entry.generation == generation).then_some(ApsAckHandle::new(
                entry.dst_addr,
                entry.aps_counter,
                generation,
            ))
        })
    }

    /// APS security of the last data frame this layer delivered upward.
    /// Read it while handling that frame's indication.
    #[inline]
    #[must_use = "the security is only read"]
    pub const fn last_rx_security(&self) -> ApsRxSecurity { self.host_rx.last }
}

/// The address of a field of the `S` storage at `slot`: `offset` bytes in,
/// typed by `_field`, which names the field `offset` measures. Only the
/// address is computed (no access), so the storage need not be initialized.
const fn field_ptr<S, T>(slot: *mut S, offset: usize, _field: fn(&S) -> &T) -> *mut T {
    slot.wrapping_byte_add(offset).cast()
}

#[cfg(test)]
mod write_into_tests {
    use super::*;
    use alloc::boxed::Box;
    use core::{mem::MaybeUninit, ptr};
    use zigbee_mac::mock;
    use zigbee_nwk::DeviceType;

    /// Fill the layer's storage with the 0xA5 poison.
    fn poison(storage: &mut MaybeUninit<ApsLayer<mock::Mac>>) {
        let bytes = storage.as_mut_ptr().cast::<u8>();
        // SAFETY: `storage` holds `size_of::<ApsLayer<mock::Mac>>()` writable
        // bytes.
        unsafe { ptr::write_bytes(bytes, 0xA5, size_of::<ApsLayer<mock::Mac>>()) }
    }

    /// Build a router's layer in `storage` with `write_into`.
    fn build_in_place(storage: &mut MaybeUninit<ApsLayer<mock::Mac>>) {
        // SAFETY: `storage` is valid, aligned storage for the layer.
        unsafe { ApsLayer::write_into(storage.as_mut_ptr(), mock::Mac::new([1; 8]), DeviceType::Router) }
    }

    /// `write_into` writes every field: storage poisoned with 0xA5 reads back
    /// as a freshly constructed layer (a skipped field would keep the
    /// poison, which static storage would only hide by being zeroed).
    #[test]
    fn write_into_initializes_every_field_over_poisoned_storage() {
        let mut storage = Box::new(MaybeUninit::<ApsLayer<mock::Mac>>::uninit());
        poison(&mut storage);
        build_in_place(&mut storage);
        // SAFETY: `write_into` initialized every field.
        let aps = unsafe { storage.assume_init_mut() };
        assert_eq!(aps.consecutive_ack_failures(), 0);
        assert_eq!(aps.next_aps_counter(), 0);
        assert!(aps.binding_table().is_empty(), "no bindings");
        assert!(aps.group_table().is_empty(), "no groups");
        assert!(aps.security().key_table().is_empty(), "no link keys");
        assert!(aps.take_network_key_join_method().is_none(), "no join method");
        assert!(!aps.take_local_remove_device(), "no Remove-Device");
        let nwk = aps.nwk();
        assert_eq!(nwk.device_type(), DeviceType::Router);
        assert!(!nwk.is_joined(), "not joined");
        assert!(nwk.rx_on_when_idle(), "receiver on when idle");
        assert!(nwk.neighbor_table().is_empty(), "no neighbors");
        assert!(nwk.address_map().is_empty(), "empty address map");
        assert_eq!(nwk.indirect_queue().pending_children().count(), 0);
        // SAFETY: the layer is initialized and dropped once.
        unsafe { storage.assume_init_drop() }
    }
}
