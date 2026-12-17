//! APS security — link key encryption/decryption.
//!
//! The APS layer provides an additional security layer on top of NWK security.
//! While NWK security uses a shared network key, APS security uses per-device
//! link keys for end-to-end encryption between two specific devices.
//!
//! Key types (Zigbee spec 4.4.1):
//! - **Trust Center Master Key**: pre-installed, used to derive TC link key
//! - **Trust Center Link Key**: shared between device and TC, used to encrypt
//!   APS transport commands
//! - **Network Key**: distributed by TC, used for NWK-level encryption
//! - **Application Link Key**: shared between two application devices for
//!   APS-level end-to-end encryption
//!
//! Zigbee 3.0 default: All devices have a well-known Trust Center link key
//! (`ZigBeeAlliance09`) pre-installed. During joining, the TC uses this key
//! to distribute the actual network key securely.
//!
//! With `global-aps-counter` (ZRHP decision 2, spec 8.4) every APS-secured
//! frame takes its counter from one reservation that the owner (the
//! coordinator's Trust Center runtime) installs after a durable commit:
//! [`Context::next_frame_counter`] still requires the key-pair entry to
//! exist, but the entry's own counter is unused, and the preconfigured global
//! keys stop sharing the NWK counter. Until a reservation is installed, at its
//! limit, and after [`Context::clear_keys`], every APS-secured send is
//! refused.

use crate::Secret;
use core::iter;
use zigbee_crypto::{
    Aes128Forward as _,
    ForwardAesProvider,
    SoftwareAes128,
    SoftwareAesProvider,
    aes_mmo_hash_with,
    ccm_star_decrypt_with,
    ccm_star_encrypt_with,
    key_fingerprint,
    zeroize_key,
};
use zigbee_types::IeeeAddress;

/// Maximum number of link key entries: 32 on a Trust Center, 256 with
/// `ncp-capacity` (spec 8.9), 128 with `ncp-capacity-compact`.
#[cfg(feature = "trust-center")]
pub const MAX_KEY_TABLE_ENTRIES: usize = if cfg!(feature = "ncp-capacity-compact") {
    128
} else if cfg!(feature = "ncp-capacity") {
    256
} else {
    32
};
/// Maximum number of link key entries.
#[cfg(not(feature = "trust-center"))]
pub const MAX_KEY_TABLE_ENTRIES: usize = 16;

/// Number of distinct key-pair entries one partner can hold: a Trust Center
/// link key and an application link key (R22 Table 4-15 key types 0x01/0x03).
pub const MAX_KEY_PAIRS_PER_PARTNER: usize = 2;
/// Maximum durable replay records reserved for global commissioning keys.
///
/// Domain equality aggregates source addresses, so this capacity is available
/// for key-fingerprint changes across provisioning history rather than being
/// consumable by attacker-chosen IEEE addresses.
pub const MAX_GLOBAL_REPLAY_ENTRIES: usize = 16;
/// Live replay state has exactly one domain for each global key regime.
const MAX_ACTIVE_GLOBAL_REPLAY_DOMAINS: usize = 2;
/// Senders of Update-Devices under the preconfigured global key that keep a
/// replay floor of their own.
///
/// They are the legacy routers of a network this Trust Center took over
/// ([`ApsReplayOrigin::PreconfiguredGlobalReport`]). A further sender takes
/// the slot of the one whose floor advanced longest ago.
pub const MAX_GLOBAL_KEY_REPORT_FLOORS: usize = 16;

/// Well-known Zigbee 3.0 default Trust Center link key (`ZigBeeAlliance09`).
pub const DEFAULT_TC_LINK_KEY: [u8; 16] = [
    0x5A, 0x69, 0x67, 0x42, 0x65, 0x65, 0x41, 0x6C, // ZigBeeAl
    0x6C, 0x69, 0x61, 0x6E, 0x63, 0x65, 0x30, 0x39, // liance09
];

/// BDB 3.0.1 distributed-security key reserved for certification testing.
///
/// Production products must install the company-specific key received during
/// certification instead of shipping this public test value.
pub const DISTRIBUTED_SECURITY_TEST_LINK_KEY: [u8; 16] =
    [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF];

/// Security level: none (Zigbee spec Table 4-28).
pub const SEC_LEVEL_NONE: u8 = 0x00;
/// Security level: 32-bit MIC, no encryption (Zigbee spec Table 4-28).
pub const SEC_LEVEL_MIC_32: u8 = 0x01;
/// Security level: 64-bit MIC, no encryption (Zigbee spec Table 4-28).
pub const SEC_LEVEL_MIC_64: u8 = 0x02;
/// Security level: 128-bit MIC, no encryption (Zigbee spec Table 4-28).
pub const SEC_LEVEL_MIC_128: u8 = 0x03;
/// Security level: encryption without a MIC (Zigbee spec Table 4-28).
pub const SEC_LEVEL_ENC: u8 = 0x04;
/// Security level: encryption with a 32-bit MIC (Zigbee spec Table 4-28).
pub const SEC_LEVEL_ENC_MIC_32: u8 = 0x05;
/// Security level: encryption with a 64-bit MIC (Zigbee spec Table 4-28).
pub const SEC_LEVEL_ENC_MIC_64: u8 = 0x06;
/// Security level: encryption with a 128-bit MIC (Zigbee spec Table 4-28).
pub const SEC_LEVEL_ENC_MIC_128: u8 = 0x07;

/// Key identifier: a data key, i.e. a link key (Zigbee spec Table 4-29).
pub const KEY_ID_DATA_KEY: u8 = 0x00;
/// Key identifier: the network key (Zigbee spec Table 4-29).
pub const KEY_ID_NETWORK_KEY: u8 = 0x01;
/// Key identifier: the key-transport key (Zigbee spec Table 4-29).
pub const KEY_ID_KEY_TRANSPORT: u8 = 0x02;
/// Key identifier: the key-load key (Zigbee spec Table 4-29).
pub const KEY_ID_KEY_LOAD: u8 = 0x03;

/// A 128-bit AES key (the type of `zigbee-crypto`).
pub type AesKey = zigbee_crypto::AesKey;

// ── Key types ───────────────────────────────────────────────────

/// APS key types (Zigbee spec Table 4-15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApsKeyType {
    /// Trust Center Master Key (pre-installed).
    TrustCenterMasterKey = 0x00,
    /// Trust Center Link Key (derived from master or well-known).
    TrustCenterLinkKey   = 0x01,
    /// Network Key (shared by all devices on the network).
    NetworkKey           = 0x02,
    /// Application Link Key (between two application devices).
    ApplicationLinkKey   = 0x03,
}

const impl From<ApsKeyType> for u8 {
    /// The key type code of R22 Table 4-12.
    #[inline]
    fn from(key_type: ApsKeyType) -> Self {
        match key_type {
            ApsKeyType::TrustCenterMasterKey => 0x00,
            ApsKeyType::TrustCenterLinkKey => 0x01,
            ApsKeyType::NetworkKey => 0x02,
            ApsKeyType::ApplicationLinkKey => 0x03,
        }
    }
}

impl ApsKeyType {
    /// The key type with the code `value`, if it is one.
    #[inline]
    #[must_use = "the code is only decoded"]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::TrustCenterMasterKey),
            0x01 => Some(Self::TrustCenterLinkKey),
            0x02 => Some(Self::NetworkKey),
            0x03 => Some(Self::ApplicationLinkKey),
            _ => None,
        }
    }
}

// ── APS security header (auxiliary header) ──────────────────────

/// APS auxiliary security header (Zigbee spec 4.5.1).
///
/// Prepended to the APS payload when APS security is enabled.
/// ```text
/// ┌─────────────────────────────────────────────────────────┐
/// │ Security Control (1 byte)                                │
/// │  ├── Security Level    (bits 0-2)                        │
/// │  ├── Key Identifier    (bits 3-4)                        │
/// │  └── Extended Nonce    (bit 5)                            │
/// ├─────────────────────────────────────────────────────────┤
/// │ Frame Counter (4 bytes LE)                                │
/// │ Source Address (8 bytes) — if Extended Nonce bit set      │
/// │ Key Sequence Number (1 byte) — if Key ID = Network Key   │
/// └─────────────────────────────────────────────────────────┘
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ApsSecurityHeader {
    /// Frame counter (for replay protection).
    pub frame_counter:    u32,
    /// Key sequence number (present if key identifier = 0x01 Network Key).
    pub key_seq_number:   Option<u8>,
    /// Security control field.
    pub security_control: u8,
    /// Source IEEE address (present if extended nonce bit set).
    pub source_address:   Option<IeeeAddress>,
}

impl ApsSecurityHeader {
    /// APS security default: Security Level 5 (ENC-MIC-32), Key ID = Data Key.
    pub const APS_DEFAULT: u8 = SEC_LEVEL_ENC_MIC_32 | (KEY_ID_DATA_KEY << 3_u32);
    /// APS security with extended nonce.
    pub const APS_DEFAULT_EXT_NONCE: u8 = SEC_LEVEL_ENC_MIC_32 | (KEY_ID_DATA_KEY << 3_u32) | (1 << 5_u32);

    /// Whether extended nonce is present.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn extended_nonce(sc: u8) -> bool { (sc >> 5_u32) & 1 != 0 }

    /// Extract key identifier from security control byte.
    #[inline]
    #[must_use = "the key identifier is only read"]
    pub const fn key_identifier(sc: u8) -> u8 { (sc >> 3_u32) & 0x03 }

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        frame_counter: u32,
        key_seq_number: Option<u8>,
        security_control: u8,
        source_address: Option<IeeeAddress>,
    ) -> Self {
        Self { frame_counter, key_seq_number, security_control, source_address }
    }

    /// Parse from raw bytes. Returns the header and the number of bytes it
    /// took; `None` when `data` is shorter than the header.
    #[inline]
    #[must_use = "the header is only parsed"]
    pub const fn parse(data: &[u8]) -> Option<(Self, usize)> {
        let (&security_control, after_control) = data.split_first()?;
        let (frame_counter, mut rest) = after_control.split_first_chunk::<4>()?;

        // Extended nonce: 8-byte source address
        let source_address = if Self::extended_nonce(security_control) {
            let (address, after_address) = rest.split_first_chunk::<8>()?;
            rest = after_address;
            Some(*address)
        } else {
            None
        };

        // Key sequence number: present when Key ID = 0x01 (Network Key)
        let key_seq_number = if Self::key_identifier(security_control) == KEY_ID_NETWORK_KEY {
            let (&sequence, after_sequence) = rest.split_first()?;
            rest = after_sequence;
            Some(sequence)
        } else {
            None
        };

        let header = Self {
            frame_counter: u32::from_le_bytes(*frame_counter),
            key_seq_number,
            security_control,
            source_address,
        };
        Some((header, data.len().saturating_sub(rest.len())))
    }

    /// Extract security level from security control byte.
    #[inline]
    #[must_use = "the security level is only read"]
    pub const fn security_level(sc: u8) -> u8 { sc & 0x07 }

    /// Serialize into a buffer. Returns bytes written: the header's length,
    /// or 0, writing nothing, when `buf` is shorter.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let len = self.wire_bytes().count();
        let Some(out) = buf.get_mut(..len) else {
            return 0;
        };
        for (slot, byte) in out.iter_mut().zip(self.wire_bytes()) {
            *slot = byte;
        }
        len
    }

    /// The header's wire bytes: security control, frame counter, then the
    /// source address and the key sequence number when present.
    fn wire_bytes(&self) -> impl Iterator<Item = u8> + use<> {
        iter::once(self.security_control)
            .chain(self.frame_counter.to_le_bytes())
            .chain(self.source_address.into_iter().flatten())
            .chain(self.key_seq_number)
    }
}

// ── Link key table entry ────────────────────────────────────────

/// Identifies the security material that protects one APS frame.
///
/// R22 §4.4.1 scopes *all* APS security state — the key itself, the outgoing
/// frame counter and the incoming (replay) frame counter — to a single entry
/// of the `apsDeviceKeyPairSet`, i.e. to a (partner address, key type) pair.
/// A device may simultaneously hold a Trust Center link key *and* an
/// application link key for the same partner; those are two independent
/// key-pair entries with two independent counter spaces, so "the peer" is not
/// a sufficient identity for replay protection or for reserving an outgoing
/// counter.
///
/// [`Self::PreconfiguredGlobal`] and [`Self::DistributedGlobal`] name the two
/// preconfigured global keys used before any key-pair entry exists for a
/// partner. They have no per-partner counter state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApsKeyOrigin {
    /// The distributed-security global link key.
    DistributedGlobal,
    /// A key-table entry (`apsDeviceKeyPairSet`).
    KeyPair {
        /// Partner IEEE address of the entry.
        partner:  IeeeAddress,
        /// Key type of the entry.
        key_type: ApsKeyType,
    },
    /// The centralized preconfigured global link key.
    PreconfiguredGlobal,
}

/// Durable identity of one APS incoming replay domain.
#[derive(Debug, Clone, Copy, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime's security journal stores each origin under its own tag; an origin it has no tag for \
              could not be journalled, so a wildcard arm there would have no correct body"
)]
pub enum ApsReplayOrigin {
    /// Aggregate replay domain for the distributed-security global key.
    ///
    /// `source` records the authenticated sender for persistence transitions
    /// and diagnostics, but it is deliberately not part of domain equality.
    DistributedGlobal {
        /// The authenticated sender.
        source: IeeeAddress,
    },
    /// The replay domain of one key-pair entry.
    KeyPair {
        /// Partner IEEE address of the entry.
        partner:  IeeeAddress,
        /// Key type of the entry.
        key_type: ApsKeyType,
    },
    /// Aggregate replay domain for the preconfigured global key.
    ///
    /// `source` records the authenticated sender for persistence transitions
    /// and diagnostics, but it is deliberately not part of domain equality.
    PreconfiguredGlobal {
        /// The authenticated sender.
        source: IeeeAddress,
    },
    /// The replay domain of one sender's Update-Device commands under the
    /// preconfigured global key: the reports of a legacy router that has no
    /// key pair of its own (`apsde`'s `ReplayDeferral::shares_global_floor`).
    ///
    /// Unlike [`Self::PreconfiguredGlobal`], `source` is part of domain
    /// equality: every such router has a floor of its own, so one router's
    /// higher counter never silences another. At most
    /// [`MAX_GLOBAL_KEY_REPORT_FLOORS`] are kept, the least recently advanced
    /// one making way for a new sender.
    PreconfiguredGlobalReport {
        /// The authenticated sender.
        source: IeeeAddress,
    },
}

#[expect(
    clippy::missing_trait_methods,
    reason = "`ne` stays the negation of `eq`: spelling it out trips `partialeq_ne_impl`"
)]
impl PartialEq for ApsReplayOrigin {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (*self, *other) {
            (
                Self::KeyPair { partner: left_partner, key_type: left_key_type },
                Self::KeyPair { partner: right_partner, key_type: right_key_type },
            ) => left_partner == right_partner && left_key_type == right_key_type,
            (Self::PreconfiguredGlobal { source: _ }, Self::PreconfiguredGlobal { source: _ })
            | (Self::DistributedGlobal { source: _ }, Self::DistributedGlobal { source: _ }) => true,
            (
                Self::PreconfiguredGlobalReport { source: left_source },
                Self::PreconfiguredGlobalReport { source: right_source },
            ) => left_source == right_source,
            _ => false,
        }
    }
}

/// Durable incoming APS replay floor bound to the key that authenticated it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApsReplayCounter {
    /// The highest frame counter verified in the domain.
    pub counter:         u32,
    /// Fingerprint of the key that verified it ([`key_fingerprint`]).
    pub key_fingerprint: u32,
    /// The replay domain.
    pub origin:          ApsReplayOrigin,
}

impl ApsReplayCounter {
    /// The floor of the same frame in its sender's Update-Device domain
    /// ([`ApsReplayOrigin::PreconfiguredGlobalReport`]), when it is a floor
    /// of the preconfigured global key; `None` otherwise.
    #[inline]
    #[must_use = "the replay floor is only built"]
    pub const fn as_global_key_report(self) -> Option<Self> {
        match self.origin {
            ApsReplayOrigin::PreconfiguredGlobal { source } => {
                Some(Self { origin: ApsReplayOrigin::PreconfiguredGlobalReport { source }, ..self })
            },
            ApsReplayOrigin::DistributedGlobal { source: _ }
            | ApsReplayOrigin::KeyPair { partner: _, key_type: _ }
            | ApsReplayOrigin::PreconfiguredGlobalReport { source: _ } => None,
        }
    }

    /// The replay floor of a frame that `key` of `origin` verified with the
    /// frame counter `counter`, sent by `source`.
    #[inline]
    #[must_use = "the replay floor is only built"]
    pub const fn from_verified(origin: ApsKeyOrigin, source: IeeeAddress, key: &AesKey, counter: u32) -> Self {
        let replay_origin = match origin {
            ApsKeyOrigin::KeyPair { partner, key_type } => ApsReplayOrigin::KeyPair { partner, key_type },
            ApsKeyOrigin::PreconfiguredGlobal => ApsReplayOrigin::PreconfiguredGlobal { source },
            ApsKeyOrigin::DistributedGlobal => ApsReplayOrigin::DistributedGlobal { source },
        };
        Self { counter, key_fingerprint: key_fingerprint(key), origin: replay_origin }
    }

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(counter: u32, key_fingerprint: u32, origin: ApsReplayOrigin) -> Self {
        Self { counter, key_fingerprint, origin }
    }
}

/// A key-pair entry candidate: which entry it is and the key it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApsKeyPair {
    /// Key material held by the entry.
    pub key:      AesKey,
    /// Key type of the key-table entry.
    pub key_type: ApsKeyType,
}

/// APS link key table entry — stores a per-device key.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ApsLinkKeyEntry {
    /// The key is a guess this Trust Center has not seen proven (the key the
    /// root of a network it took over derives for a device of that network,
    /// registered provisional): until a frame authenticates under it (its
    /// incoming floor is committed), a frame of the partner is also tried
    /// under the default global key, which a legacy device of that network
    /// may hold instead (see [`Context::global_key_fallback_open`]).
    pub global_key_fallback: bool,
    /// Incoming frame counter for replay protection.
    pub incoming_frame_counter: u32,
    /// Whether an authenticated incoming frame counter has been committed.
    pub incoming_frame_counter_valid: bool,
    /// 128-bit link key.
    pub key: AesKey,
    /// Key type (TC link key or application link key).
    pub key_type: ApsKeyType,
    /// Outgoing frame counter for this key.
    pub outgoing_frame_counter: u32,
    /// Exclusive upper bound of the durably reserved outgoing-counter range.
    pub outgoing_frame_counter_limit: u32,
    /// Partner device IEEE address.
    pub partner_address: IeeeAddress,
}

impl ApsLinkKeyEntry {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        incoming_frame_counter: u32,
        incoming_frame_counter_valid: bool,
        key: AesKey,
        key_type: ApsKeyType,
        outgoing_frame_counter: u32,
        outgoing_frame_counter_limit: u32,
        partner_address: IeeeAddress,
    ) -> Self {
        Self {
            global_key_fallback: false,
            incoming_frame_counter,
            incoming_frame_counter_valid,
            key,
            key_type,
            outgoing_frame_counter,
            outgoing_frame_counter_limit,
            partner_address,
        }
    }

    /// It with [`Self::global_key_fallback`] set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_global_key_fallback(mut self, value: bool) -> Self {
        self.global_key_fallback = value;
        self
    }
}

/// The reserved global outgoing APS frame counter (`global-aps-counter`).
///
/// `current` is the next value to use; `limit` is the exclusive, durably
/// reserved upper bound. Values at or beyond `limit` are never used.
#[cfg(feature = "global-aps-counter")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GlobalApsCounter {
    /// The next value to use.
    pub current: u32,
    /// The exclusive, durably reserved upper bound.
    pub limit:   u32,
}

// ── APS Security context ────────────────────────────────────────

/// APS security state — manages link keys and APS-level encryption.
pub struct Context {
    /// Pre-configured Trust Center link key (default: `ZigBeeAlliance09`).
    default_tc_link_key:           AesKey,
    /// Product-specific distributed-security global key.
    ///
    /// It is absent by default because the public BDB test key must never be
    /// mistaken for production provisioning.
    distributed_security_link_key: Option<AesKey>,
    /// The root key of an `EmberZNet` Trust Center in hashed link-key mode
    /// whose network this Trust Center took over: a partner without a
    /// key-pair entry may hold `derive_ezsp_hashed_link_key(root, partner)`
    /// (see [`Self::set_ezsp_hashed_link_key_root`]).
    ezsp_hashed_link_key_root:     Option<AesKey>,
    /// Per-sender floors of Update-Device commands under the preconfigured
    /// global key ([`ApsReplayOrigin::PreconfiguredGlobalReport`]), least
    /// recently advanced first. They are durable like every APS floor, so a
    /// captured report stays a replay across a reboot, when no NWK floor of
    /// the hop that secured it exists yet. Dropped with the global floors.
    global_key_report_floors:      heapless::Vec<ApsReplayCounter, MAX_GLOBAL_KEY_REPORT_FLOORS>,
    /// The global outgoing counter reservation (`global-aps-counter`).
    #[cfg(feature = "global-aps-counter")]
    global_outgoing:               Option<GlobalApsCounter>,
    /// Aggregate replay state for the two global commissioning keys.
    ///
    /// One floor per global key regardless of sender (finding F15, kept by
    /// design): per-sender floors would let attacker-chosen IEEE addresses
    /// exhaust the table or evict the Trust Center's floor. The accepted
    /// cost is that a *second* legitimate sender under the same global key
    /// (or a Trust Center whose APS counter restarted, e.g. after its own
    /// factory reset) is rejected until its counter passes the floor. The
    /// floor is dropped by [`Self::clear_keys`] (leave / factory reset) and
    /// whenever the global key value changes. An Update-Device under the
    /// preconfigured global key is neither checked against nor advances it:
    /// it has a floor per sender in [`Self::global_key_report_floors`] (the
    /// reports of legacy routers, `apsde`'s
    /// `ReplayDeferral::shares_global_floor`).
    global_replay_table:           heapless::Vec<ApsReplayCounter, MAX_ACTIVE_GLOBAL_REPLAY_DOMAINS>,
    /// Link key table.
    key_table:                     heapless::Vec<ApsLinkKeyEntry, MAX_KEY_TABLE_ENTRIES>,
    /// Key-pair entries whose key was replaced by [`Self::add_key`] while
    /// carrying a committed incoming floor: that floor was established under
    /// the previous key and no frame has yet been verified with the new one.
    stale_incoming_floors:         heapless::Vec<(IeeeAddress, ApsKeyType), MAX_KEY_TABLE_ENTRIES>,
}

impl Context {
    /// Add a link key to the key table.
    ///
    /// # Errors
    ///
    /// The entry itself when the table is full.
    #[inline]
    pub fn add_key(&mut self, entry: ApsLinkKeyEntry) -> Result<(), ApsLinkKeyEntry> {
        // Update existing entry for same partner
        if let Some(existing) = self.find_key_mut(&entry.partner_address, entry.key_type) {
            let key_changed = existing.key != entry.key;
            existing.key = entry.key;
            existing.outgoing_frame_counter = entry.outgoing_frame_counter;
            existing.outgoing_frame_counter_limit = entry.outgoing_frame_counter_limit;
            existing.incoming_frame_counter = entry.incoming_frame_counter;
            existing.incoming_frame_counter_valid = entry.incoming_frame_counter_valid;
            existing.global_key_fallback = entry.global_key_fallback;
            if key_changed {
                self.set_stale_incoming_floor(
                    entry.partner_address,
                    entry.key_type,
                    entry.incoming_frame_counter_valid,
                );
            }
            return Ok(());
        }
        self.key_table.push(entry)?;
        Ok(())
    }

    /// Build CCM* nonce from APS security header.
    /// Nonce (13 bytes) = source address (8) || frame counter (4) ||
    /// security control (1).
    ///
    /// Per Zigbee spec B.4.1: the `SecurityLevel` in the nonce must use the
    /// ACTUAL security level (5 = ENC-MIC-32), not the OTA value (always 0 on
    /// the wire).
    const fn build_nonce(header: &ApsSecurityHeader) -> [u8; 13] {
        let [a0, a1, a2, a3, a4, a5, a6, a7] = header.source_address.unwrap_or([0; 8]);
        let [c0, c1, c2, c3] = header.frame_counter.to_le_bytes();
        // Replace OTA security level (0) with actual level (5 = ENC-MIC-32)
        let actual_sc = (header.security_control & !0x07) | SEC_LEVEL_ENC_MIC_32;
        [a0, a1, a2, a3, a4, a5, a6, a7, c0, c1, c2, c3, actual_sc]
    }

    /// Check incoming frame counter for replay (read-only — does NOT update
    /// state). Returns true if the frame counter is valid (newer than last
    /// seen). Call `commit_frame_counter()` only after successful MIC
    /// verification.
    #[inline]
    #[must_use = "the replay check is only evaluated"]
    pub fn check_frame_counter(&self, partner: &IeeeAddress, key_type: ApsKeyType, counter: u32) -> bool {
        // Unknown partner — allow with default TC link key (first contact)
        self.find_key(partner, key_type)
            .is_none_or(|entry| !entry.incoming_frame_counter_valid || counter > entry.incoming_frame_counter)
    }

    /// Replay check scoped to the key-pair entry that would decrypt the frame.
    ///
    /// The replay window belongs to the key, not to the peer: a partner that
    /// holds both a Trust Center and an application link key has two
    /// independent windows, and advancing one must never suppress or admit a
    /// frame protected by the other.
    ///
    /// Global keys have no key-pair entry and therefore no committed counter;
    /// they are used only for the initial authenticated key transport.
    #[inline]
    #[must_use = "the replay check is only evaluated"]
    pub fn check_frame_counter_for(&self, origin: &ApsKeyOrigin, counter: u32) -> bool {
        match *origin {
            ApsKeyOrigin::KeyPair { partner, key_type } => self.check_frame_counter(&partner, key_type, counter),
            ApsKeyOrigin::PreconfiguredGlobal | ApsKeyOrigin::DistributedGlobal => true,
        }
    }

    /// Check a replay floor for either a key-pair entry or an aggregate global
    /// commissioning-key domain.
    #[inline]
    #[must_use = "the replay check is only evaluated"]
    pub fn check_replay_counter(&self, replay: &ApsReplayCounter) -> bool {
        match replay.origin {
            ApsReplayOrigin::KeyPair { partner, key_type } => {
                self.check_frame_counter(&partner, key_type, replay.counter)
            },
            ApsReplayOrigin::PreconfiguredGlobal { source: _ } | ApsReplayOrigin::DistributedGlobal { source: _ } => {
                self.global_replay_table
                    .iter()
                    .find(|entry| entry.origin == replay.origin)
                    .map_or_else(|| !self.global_replay_table.is_full(), |entry| replay.counter > entry.counter)
            },
            ApsReplayOrigin::PreconfiguredGlobalReport { source: _ } => self
                .global_key_report_floors
                .iter()
                .find(|entry| entry.origin == replay.origin)
                .is_none_or(|entry| replay.counter > entry.counter),
        }
    }

    /// Remove application link keys while retaining Trust Center link keys.
    #[inline]
    pub fn clear_application_link_keys(&mut self) {
        let mut index = 0;
        while let Some(entry) = self.key_table.get(index) {
            if entry.key_type == ApsKeyType::ApplicationLinkKey {
                self.wipe_and_remove_key_slot(index);
            } else {
                index = index.saturating_add(1);
            }
        }
        self.stale_incoming_floors.retain(|&(_, kind)| kind != ApsKeyType::ApplicationLinkKey);
    }

    /// Remove the distributed-security global link key.
    #[inline]
    pub fn clear_distributed_security_link_key(&mut self) {
        self.distributed_security_link_key = None;
        self.global_replay_table
            .retain(|entry| !matches!(entry.origin, ApsReplayOrigin::DistributedGlobal { source: _ }));
    }

    /// Drop the global outgoing counter reservation: APS-secured sends are
    /// refused until a new one is installed (network left, Trust Center state
    /// cleared).
    #[cfg(feature = "global-aps-counter")]
    #[inline]
    pub const fn clear_global_outgoing_counter(&mut self) { self.global_outgoing = None; }

    /// Remove all negotiated link keys and the `EmberZNet` hashed link-key
    /// root while retaining the configured default Trust Center key, and
    /// (`global-aps-counter`) drop the global outgoing counter reservation.
    /// Key material is wiped before the slots are released.
    #[inline]
    pub fn clear_keys(&mut self) {
        for entry in &mut self.key_table {
            zeroize_key(&mut entry.key);
        }
        self.key_table.clear();
        self.global_replay_table.clear();
        self.global_key_report_floors.clear();
        self.stale_incoming_floors.clear();
        self.set_ezsp_hashed_link_key_root(None);
        #[cfg(feature = "global-aps-counter")]
        {
            self.global_outgoing = None;
        }
    }

    /// Commit frame counter after successful decryption + MIC verification.
    /// This is the second phase of the two-phase replay protection.
    #[inline]
    pub fn commit_frame_counter(&mut self, partner: &IeeeAddress, key_type: ApsKeyType, counter: u32) {
        if let Some(entry) = self
            .find_key_mut(partner, key_type)
            .filter(|candidate| !candidate.incoming_frame_counter_valid || counter > candidate.incoming_frame_counter)
        {
            entry.incoming_frame_counter = counter;
            entry.incoming_frame_counter_valid = true;
            // The floor is now established under the current key.
            self.set_stale_incoming_floor(*partner, key_type, false);
        }
    }

    /// Commit a verified frame counter to the key-pair entry named by
    /// `origin`. Call only after the MIC has verified with that entry's key.
    #[inline]
    pub fn commit_frame_counter_for(&mut self, origin: &ApsKeyOrigin, counter: u32) {
        if let ApsKeyOrigin::KeyPair { partner, key_type } = *origin {
            self.commit_frame_counter(&partner, key_type, counter);
        }
    }

    /// Commit a verified APS replay floor after durable storage succeeds.
    #[inline]
    pub fn commit_replay_counter(&mut self, replay: ApsReplayCounter) {
        match replay.origin {
            ApsReplayOrigin::KeyPair { partner, key_type } => {
                self.commit_frame_counter(&partner, key_type, replay.counter);
            },
            ApsReplayOrigin::PreconfiguredGlobal { source: _ } | ApsReplayOrigin::DistributedGlobal { source: _ } => {
                if let Some(entry) = self.global_replay_table.iter_mut().find(|entry| entry.origin == replay.origin) {
                    if replay.counter > entry.counter {
                        *entry = replay;
                    }
                } else {
                    // One domain per global key regime: the table holds both.
                    self.global_replay_table.push(replay).unwrap_or_else(drop);
                }
            },
            ApsReplayOrigin::PreconfiguredGlobalReport { source: _ } => {
                // An advanced floor moves to the most recent end; a floor is
                // never lowered. The security journal keeps the same order
                // and bound, so a restore rebuilds this table as it was.
                let floors = &mut self.global_key_report_floors;
                if let Some(index) = floors.iter().position(|entry| entry.origin == replay.origin) {
                    if floors.get(index).is_some_and(|stored| replay.counter > stored.counter) {
                        let _: ApsReplayCounter = floors.remove(index);
                        floors.push(replay).unwrap_or_else(drop);
                    }
                } else {
                    if floors.is_full() {
                        let _: ApsReplayCounter = floors.remove(0);
                    }
                    floors.push(replay).unwrap_or_else(drop);
                }
            },
        }
    }

    /// Decrypt an APS payload (software-AES wrapper over
    /// [`Self::decrypt_with`]).
    #[inline]
    #[must_use = "the plaintext is only computed"]
    pub fn decrypt(
        &self,
        aps_header: &[u8],
        ciphertext: &[u8],
        key: &AesKey,
        security_header: &ApsSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>> {
        self.decrypt_with(&mut SoftwareAesProvider::new(), aps_header, ciphertext, key, security_header)
    }

    /// Decrypt and verify an APS payload using CCM* keyed by `provider`.
    ///
    /// Returns `None` on a MIC mismatch **and** on a hardware AES failure —
    /// both hard failures with no software fall-back.
    #[inline]
    pub fn decrypt_with<P>(
        &self,
        provider: &mut P,
        aps_header: &[u8],
        ciphertext: &[u8],
        key: &AesKey,
        security_header: &ApsSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>>
    where
        P: ForwardAesProvider,
    {
        if ciphertext.len() < 4 {
            return None;
        }
        let nonce = Self::build_nonce(security_header);
        let mut cipher = provider.forward_cipher(key);
        match ccm_star_decrypt_with(&mut cipher, &nonce, aps_header, ciphertext) {
            Ok(result) => result,
            Err(_hardware_error) => {
                log::error!("[APS] Hardware AES decrypt failed; dropping frame");
                None
            },
        }
    }

    /// Get the default Trust Center link key.
    #[inline]
    #[must_use = "the key is only read"]
    pub const fn default_tc_link_key(&self) -> &AesKey { &self.default_tc_link_key }

    /// Return the configured distributed-security global link key.
    #[inline]
    #[must_use = "the key is only read"]
    pub const fn distributed_security_link_key(&self) -> Option<&AesKey> { self.distributed_security_link_key.as_ref() }

    /// Encrypt an APS payload using AES-128-CCM* with a link key.
    ///
    /// # Arguments
    /// * `aps_header` - Serialized APS header (authenticated but not encrypted)
    /// * `payload` - Plaintext APS payload
    /// * `key` - Link key to use
    /// * `security_header` - APS security auxiliary header
    ///
    /// Returns: encrypted payload + 4-byte MIC appended.
    ///
    /// Software-AES wrapper over [`Self::encrypt_with`]; the embedded data
    /// path uses `encrypt_with` with the MAC so a hardware AES backend can
    /// serve CCM*.
    #[inline]
    #[must_use = "the ciphertext is only computed"]
    pub fn encrypt(
        &self,
        aps_header: &[u8],
        payload: &[u8],
        key: &AesKey,
        security_header: &ApsSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>> {
        self.encrypt_with(&mut SoftwareAesProvider::new(), aps_header, payload, key, security_header)
    }

    /// Encrypt an APS payload using CCM* keyed by `provider`.
    ///
    /// A hardware AES failure surfaces as `None` (never a silent software
    /// fall-back) — see the `Err` arm.
    #[inline]
    pub fn encrypt_with<P>(
        &self,
        provider: &mut P,
        aps_header: &[u8],
        payload: &[u8],
        key: &AesKey,
        security_header: &ApsSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>>
    where
        P: ForwardAesProvider,
    {
        let nonce = Self::build_nonce(security_header);
        let mut cipher = provider.forward_cipher(key);
        match ccm_star_encrypt_with(&mut cipher, &nonce, aps_header, payload) {
            Ok(result) => result,
            Err(_hardware_error) => {
                log::error!("[APS] Hardware AES encrypt failed; dropping frame");
                None
            },
        }
    }

    /// The `EmberZNet` hashed link-key root this Trust Center derives the
    /// keys of partners without a key-pair entry from, if any.
    #[inline]
    #[must_use = "the root is only read"]
    pub const fn ezsp_hashed_link_key_root(&self) -> Option<&AesKey> { self.ezsp_hashed_link_key_root.as_ref() }

    /// Find any link key for a partner device (TC link key preferred).
    #[inline]
    #[must_use = "the entry is only looked up"]
    pub fn find_any_key(&self, partner: &IeeeAddress) -> Option<&ApsLinkKeyEntry> {
        // Prefer TC link key, then application link key
        self.find_key(partner, ApsKeyType::TrustCenterLinkKey)
            .or_else(|| self.find_key(partner, ApsKeyType::ApplicationLinkKey))
    }

    /// Find a link key for a partner device.
    #[inline]
    #[must_use = "the entry is only looked up"]
    pub fn find_key(&self, partner: &IeeeAddress, key_type: ApsKeyType) -> Option<&ApsLinkKeyEntry> {
        let index = self.key_index(*partner, key_type)?;
        self.key_table.get(index)
    }

    /// Find a mutable link-key entry for a partner device.
    #[inline]
    pub fn find_key_mut(&mut self, partner: &IeeeAddress, key_type: ApsKeyType) -> Option<&mut ApsLinkKeyEntry> {
        let index = self.key_index(*partner, key_type)?;
        self.key_table.get_mut(index)
    }

    /// Whether a frame of `partner` is also tried under the default global
    /// key although it has a key pair: its Trust Center link key is marked
    /// [`ApsLinkKeyEntry::global_key_fallback`] and no frame has authenticated
    /// under it yet. Once one has, the key is proven and the partner keeps to
    /// it (no global-key fallback for a device with a key of its own).
    #[inline]
    #[must_use = "the answer is only read"]
    pub fn global_key_fallback_open(&self, partner: &IeeeAddress) -> bool {
        let default_key = &self.default_tc_link_key;
        self.find_key(partner, ApsKeyType::TrustCenterLinkKey)
            .filter(|entry| entry.global_key_fallback && !entry.incoming_frame_counter_valid)
            .is_some_and(|entry| entry.key != *default_key)
    }

    /// The installed global outgoing counter reservation, if any
    /// (`global-aps-counter`).
    #[cfg(feature = "global-aps-counter")]
    #[inline]
    #[must_use = "the reservation is only read"]
    pub const fn global_outgoing_counter(&self) -> Option<GlobalApsCounter> { self.global_outgoing }

    /// Whether the committed incoming replay floor of this key-pair entry was
    /// established under a previous key value (the key was replaced and no
    /// frame has been verified with the new key since).
    #[inline]
    #[must_use = "the flag is only read"]
    pub fn incoming_floor_predates_key(&self, partner: &IeeeAddress, key_type: ApsKeyType) -> bool {
        self.stale_floor_index(*partner, key_type).is_some()
    }

    /// Number of keys in the table.
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn key_count(&self) -> usize { self.key_table.len() }

    /// Whether any currently installed APS key uses `key_fingerprint`.
    ///
    /// Replay-counter retirement uses a key-wide tombstone, so callers must
    /// not apply one while the same key material remains live in another
    /// key-pair entry or global commissioning-key domain.
    #[inline]
    #[must_use = "the flag is only read"]
    pub fn key_fingerprint_is_live(&self, fingerprint: u32) -> bool {
        key_fingerprint(&self.default_tc_link_key) == fingerprint
            || self.distributed_security_link_key.as_ref().is_some_and(|key| key_fingerprint(key) == fingerprint)
            || self.key_table.iter().any(|entry| key_fingerprint(&entry.key) == fingerprint)
    }

    /// Key material currently installed for `origin`.
    ///
    /// Returns `None` when the key-pair entry named by `origin` has been
    /// removed (a Remove-Device, a re-key that dropped the entry, or a factory
    /// reset), so a caller that must re-secure a frame fails explicitly rather
    /// than falling back to another key.
    #[inline]
    #[must_use = "the key is only looked up"]
    pub fn key_for_origin(&self, origin: &ApsKeyOrigin) -> Option<AesKey> {
        match *origin {
            ApsKeyOrigin::KeyPair { partner, key_type } => self.find_key(&partner, key_type).map(|entry| entry.key),
            ApsKeyOrigin::PreconfiguredGlobal => Some(self.default_tc_link_key),
            ApsKeyOrigin::DistributedGlobal => self.distributed_security_link_key,
        }
    }

    /// Index of the key-pair entry for `(partner, key_type)`. Every key-table
    /// lookup goes through this one out-of-line search.
    #[inline(never)]
    fn key_index(&self, partner: IeeeAddress, key_type: ApsKeyType) -> Option<usize> {
        self.key_table.iter().position(|entry| entry.partner_address == partner && entry.key_type == key_type)
    }

    /// Key-pair entries that can secure traffic with `partner`, most specific
    /// first (Trust Center link key, then application link key).
    ///
    /// An incoming APS frame does not name the key-pair entry that secured it
    /// — the key identifier only distinguishes data/key-transport/key-load
    /// derivations of *some* link key (R22 Table 4-29). When a partner holds
    /// both a Trust Center and an application link key, the receiver must be
    /// able to try each entry and bind the replay counter to the one whose MIC
    /// actually verified, instead of assuming one of them.
    #[inline]
    #[must_use = "the entries are only looked up"]
    pub fn key_pairs_for(&self, partner: &IeeeAddress) -> heapless::Vec<ApsKeyPair, MAX_KEY_PAIRS_PER_PARTNER> {
        [ApsKeyType::TrustCenterLinkKey, ApsKeyType::ApplicationLinkKey]
            .into_iter()
            .filter_map(|key_type| {
                self.find_key(partner, key_type).map(|entry| ApsKeyPair { key: entry.key, key_type })
            })
            .collect()
    }

    /// Get the key table as a slice.
    #[inline]
    #[must_use = "the table is only read"]
    pub fn key_table(&self) -> &[ApsLinkKeyEntry] { &self.key_table }

    /// Create the security state: an empty key table and the well-known
    /// default Trust Center link key.
    #[inline]
    #[must_use = "the security state is only built"]
    pub const fn new() -> Self {
        Self {
            key_table: heapless::Vec::new(),
            default_tc_link_key: DEFAULT_TC_LINK_KEY,
            distributed_security_link_key: None,
            ezsp_hashed_link_key_root: None,
            global_replay_table: heapless::Vec::new(),
            global_key_report_floors: heapless::Vec::new(),
            stale_incoming_floors: heapless::Vec::new(),
            #[cfg(feature = "global-aps-counter")]
            global_outgoing: None,
        }
    }

    /// Reserve the next outgoing frame counter for a partner key: the
    /// pre-increment value. `None` when the key-pair entry does not exist or
    /// its durably reserved range is exhausted.
    ///
    /// With `global-aps-counter` the entry must exist, but the value comes
    /// from the global counter (`next_global_frame_counter`).
    #[inline]
    pub fn next_frame_counter(&mut self, partner: &IeeeAddress, key_type: ApsKeyType) -> Option<u32> {
        #[cfg(feature = "global-aps-counter")]
        {
            self.find_key(partner, key_type)?;
            self.next_global_frame_counter()
        }
        #[cfg(not(feature = "global-aps-counter"))]
        {
            let entry = self.find_key_mut(partner, key_type)?;
            if entry.outgoing_frame_counter >= entry.outgoing_frame_counter_limit {
                log::error!("[APS] Link-key frame counter reservation exhausted");
                return None;
            }
            let counter = entry.outgoing_frame_counter;
            // Below the limit, so the increment cannot overflow.
            entry.outgoing_frame_counter = counter.checked_add(1)?;
            Some(counter)
        }
    }

    /// Next value of the global outgoing counter (`global-aps-counter`);
    /// `None` (send refused) when none is installed or the reservation is
    /// exhausted.
    #[cfg(feature = "global-aps-counter")]
    #[inline]
    pub fn next_global_frame_counter(&mut self) -> Option<u32> {
        let Some(counter) = self.global_outgoing.as_mut() else {
            log::error!("[APS] No global outgoing counter reservation");
            return None;
        };
        if counter.current >= counter.limit {
            log::error!("[APS] Global frame counter reservation exhausted");
            return None;
        }
        let value = counter.current;
        // Below the limit, so the increment cannot overflow.
        counter.current = value.checked_add(1)?;
        Some(value)
    }

    /// Remove a link key by partner address and key type.
    #[inline]
    pub fn remove_key(&mut self, partner: &IeeeAddress, key_type: ApsKeyType) -> bool {
        let Some(index) = self.key_index(*partner, key_type) else {
            return false;
        };
        self.wipe_and_remove_key_slot(index);
        self.set_stale_incoming_floor(*partner, key_type, false);
        true
    }

    /// Whether `replay` still names the same live APS key domain.
    #[inline]
    #[must_use = "the flag is only read"]
    pub fn replay_counter_key_is_live(&self, replay: &ApsReplayCounter) -> bool {
        self.replay_key(replay.origin).is_some_and(|key| key_fingerprint(&key) == replay.key_fingerprint)
    }

    /// The key currently installed for the replay domain `origin`.
    fn replay_key(&self, origin: ApsReplayOrigin) -> Option<AesKey> {
        match origin {
            ApsReplayOrigin::KeyPair { partner, key_type } => self.find_key(&partner, key_type).map(|entry| entry.key),
            ApsReplayOrigin::PreconfiguredGlobal { source: _ }
            | ApsReplayOrigin::PreconfiguredGlobalReport { source: _ } => Some(self.default_tc_link_key),
            ApsReplayOrigin::DistributedGlobal { source: _ } => self.distributed_security_link_key,
        }
    }

    /// Reset the incoming replay floor of a key-pair entry only if it belongs
    /// to a previous key value. A floor committed under the current key is
    /// never lowered: that would re-admit already-seen frames (R22 §4.4.1.2).
    /// Returns whether the floor was reset.
    #[inline]
    pub fn reset_stale_incoming_floor(&mut self, partner: &IeeeAddress, key_type: ApsKeyType) -> bool {
        if !self.incoming_floor_predates_key(partner, key_type) {
            return false;
        }
        self.set_stale_incoming_floor(*partner, key_type, false);
        if let Some(entry) = self.find_key_mut(partner, key_type) {
            entry.incoming_frame_counter = 0;
            entry.incoming_frame_counter_valid = false;
            return true;
        }
        false
    }

    /// Restore a durable APS replay floor only if its key identity still
    /// matches live security material.
    #[inline]
    pub fn restore_replay_counter(&mut self, replay: ApsReplayCounter) -> bool {
        if !self.replay_counter_key_is_live(&replay) {
            return false;
        }
        self.commit_replay_counter(replay);
        true
    }

    /// Set the default Trust Center link key.
    #[inline]
    pub fn set_default_tc_link_key(&mut self, key: AesKey) {
        if self.default_tc_link_key != key {
            self.global_replay_table
                .retain(|entry| !matches!(entry.origin, ApsReplayOrigin::PreconfiguredGlobal { source: _ }));
            self.global_key_report_floors.clear();
        }
        self.default_tc_link_key = key;
    }

    /// Install the product's distributed-security global link key.
    #[inline]
    pub fn set_distributed_security_link_key(&mut self, key: AesKey) {
        if self.distributed_security_link_key != Some(key) {
            self.global_replay_table
                .retain(|entry| !matches!(entry.origin, ApsReplayOrigin::DistributedGlobal { source: _ }));
        }
        self.distributed_security_link_key = Some(key);
    }

    /// Keep (`Some`) or forget the root key of the `EmberZNet` Trust Center
    /// in hashed link-key mode whose network this Trust Center runs. With a
    /// root, an APS-secured frame from a partner without a key-pair entry is
    /// also tried under the partner's derived key, which that Trust Center
    /// gave it ([`derive_ezsp_hashed_link_key`]).
    #[inline]
    pub fn set_ezsp_hashed_link_key_root(&mut self, root: Option<AesKey>) {
        if let Some(mut previous) = self.ezsp_hashed_link_key_root.take() {
            zeroize_key(&mut previous);
        }
        self.ezsp_hashed_link_key_root = root;
    }

    /// Install (or advance) the global outgoing counter reservation
    /// (`global-aps-counter`).
    ///
    /// Only moves forward: `current` and `limit` may not fall below the
    /// installed values, and `current <= limit`. Returns `false` (nothing
    /// changed) otherwise.
    #[cfg(feature = "global-aps-counter")]
    #[inline]
    pub const fn set_global_outgoing_counter(&mut self, current: u32, limit: u32) -> bool {
        if current > limit {
            return false;
        }
        if let Some(installed) = self.global_outgoing
            && (current < installed.current || limit < installed.limit)
        {
            return false;
        }
        self.global_outgoing = Some(GlobalApsCounter { current, limit });
        true
    }

    /// Mark (`stale`) or unmark the incoming floor of `(partner, key_type)`
    /// as established under a previous key value.
    fn set_stale_incoming_floor(&mut self, partner: IeeeAddress, key_type: ApsKeyType, stale: bool) {
        match (self.stale_floor_index(partner, key_type), stale) {
            (None, true) => {
                // Capacity equals the key table, so this cannot overflow.
                self.stale_incoming_floors.push((partner, key_type)).unwrap_or_else(drop);
            },
            (Some(index), false) => {
                self.stale_incoming_floors.swap_remove(index);
            },
            _ => {},
        }
    }

    /// Index of `(partner, key_type)` in the stale-floor list.
    #[inline(never)]
    fn stale_floor_index(&self, partner: IeeeAddress, key_type: ApsKeyType) -> Option<usize> {
        self.stale_incoming_floors.iter().position(|&(address, kind)| address == partner && kind == key_type)
    }

    /// Remove the entry at `index` without leaving its key — or a stale copy
    /// of any other key — in a released slot: the entry is swapped (both
    /// slots rewritten) to the tail, wiped there in place, then popped.
    fn wipe_and_remove_key_slot(&mut self, index: usize) {
        let Some(last) = self.key_table.len().checked_sub(1) else {
            return;
        };
        self.key_table.swap(index, last);
        if let Some(tail) = self.key_table.last_mut() {
            zeroize_key(&mut tail.key);
        }
        if let Some(mut removed) = self.key_table.pop() {
            zeroize_key(&mut removed.key);
        }
    }
}

impl Default for Context {
    #[inline]
    fn default() -> Self { Self::new() }
}

// ── Matyas-Meyer-Oseas Hash & HMAC-MMO ──────────────────────────
// Used for APS key derivation (Zigbee spec Appendix B).

/// Derive Key-Load Key from TC link key (Zigbee spec §4.5.3.4).
///
/// Key-Load Key = HMAC-MMO(Link Key, 0x02). Software-AES wrapper over
/// [`derive_key_load_key_with`].
#[inline]
#[must_use = "the key is only derived"]
pub fn derive_key_load_key(link_key: &AesKey) -> AesKey { software_hmac_mmo(link_key, &[0x02]) }

/// [`derive_key_load_key`] keyed through `provider`; `None` on an AES backend
/// failure.
#[inline]
pub fn derive_key_load_key_with<P>(provider: &mut P, link_key: &AesKey) -> Option<AesKey>
where
    P: ForwardAesProvider,
{
    hmac_mmo_with(provider, link_key, &[0x02])
}

/// Derive Key-Transport Key from TC link key (Zigbee spec §4.5.3.4).
///
/// Key-Transport Key = HMAC-MMO(Link Key, 0x00). Software-AES wrapper over
/// [`derive_key_transport_key_with`].
#[inline]
#[must_use = "the key is only derived"]
pub fn derive_key_transport_key(link_key: &AesKey) -> AesKey { software_hmac_mmo(link_key, &[0x00]) }

/// [`derive_key_transport_key`] keyed through `provider`; `None` on an AES
/// backend failure.
#[inline]
pub fn derive_key_transport_key_with<P>(provider: &mut P, link_key: &AesKey) -> Option<AesKey>
where
    P: ForwardAesProvider,
{
    hmac_mmo_with(provider, link_key, &[0x00])
}

/// The unique Trust Center link key an `EmberZNet` Trust Center in hashed
/// link-key mode uses for `device`.
///
/// In that mode (`EMBER_TRUST_CENTER_USES_HASHED_LINK_KEY`) the key is the
/// keyed hash (B.1.4) of the device's EUI-64 with the root key `root`
/// (`stack_specific.ezsp.hashed_tclk` of an `EmberZNet` backup).
///
/// `EmberZNet` keys the hash with the root as the host gave it (no byte
/// reversal) and hashes the 8 bytes of the device's `EmberEUI64` as stored,
/// i.e. in over-the-air (little-endian) byte order, which is the order of
/// [`IeeeAddress`] here; the HMAC is the one of [`derive_key_transport_key`]
/// (pads 0x36/0x5C, AES-MMO). Bit-identical to `EmberZNet` 8.2.2: the tests
/// hold keys its own stack library derived (`mmo_tests`,
/// `EMBERZNET_HASHED_TCLK`).
/// Software-AES wrapper over [`derive_ezsp_hashed_link_key_with`].
#[inline]
#[must_use = "the key is only derived"]
pub fn derive_ezsp_hashed_link_key(root: &AesKey, device: &[u8; 8]) -> AesKey { software_hmac_mmo(root, device) }

/// [`derive_ezsp_hashed_link_key`] keyed through `provider`; `None` on an
/// AES backend failure.
#[inline]
pub fn derive_ezsp_hashed_link_key_with<P>(provider: &mut P, root: &AesKey, device: &[u8; 8]) -> Option<AesKey>
where
    P: ForwardAesProvider,
{
    hmac_mmo_with(provider, root, device)
}

/// Derive the Verify-Key hash for APSME-VERIFY-KEY (Zigbee spec B.1.4).
///
/// Verify-Key Hash = HMAC-MMO(Link Key, 0x03). The source IEEE address is a
/// separate command field and is not part of the keyed-hash input.
/// Software-AES wrapper over [`derive_verify_key_hash_with`].
#[inline]
#[must_use = "the hash is only derived"]
pub fn derive_verify_key_hash(link_key: &AesKey) -> AesKey { software_hmac_mmo(link_key, &[0x03]) }

/// [`derive_verify_key_hash`] keyed through `provider`; `None` on an AES
/// backend failure.
#[inline]
pub fn derive_verify_key_hash_with<P>(provider: &mut P, link_key: &AesKey) -> Option<AesKey>
where
    P: ForwardAesProvider,
{
    hmac_mmo_with(provider, link_key, &[0x03])
}

/// HMAC-MMO keyed hash (Zigbee spec B.1.4), keyed through `provider`.
///
/// HMAC(Key, M) = Hash( (Key XOR opad) || Hash( (Key XOR ipad) || M ) ).
/// Returns `None` on an AES backend failure and for a message longer than 32
/// bytes. The pads, the hash inputs and the inner hash are key-equivalent:
/// they live in [`Secret`]s, wiped on every return path.
fn hmac_mmo_with<P>(provider: &mut P, key: &AesKey, message: &[u8]) -> Option<AesKey>
where
    P: ForwardAesProvider,
{
    let mut ipad_key = Secret::new([0x36_u8; 16]);
    let mut opad_key = Secret::new([0x5C_u8; 16]);
    for ((ipad, opad), &key_byte) in ipad_key.iter_mut().zip(opad_key.iter_mut()).zip(key) {
        *ipad ^= key_byte;
        *opad ^= key_byte;
    }

    // Inner hash: Hash(ipad_key || message), with at most 32 bytes of message.
    let mut inner_input = Secret::<48>::zeroed();
    let (inner_pad, inner_message) = inner_input.split_first_chunk_mut::<16>()?;
    *inner_pad = *ipad_key;
    inner_message.get_mut(..message.len())?.copy_from_slice(message);
    let inner_len = message.len().checked_add(16)?;
    let inner_hash = Secret::new(aes_mmo_hash_with(provider, inner_input.get(..inner_len)?).ok()?);

    // Outer hash: Hash(opad_key || inner_hash)
    let mut outer_input = Secret::<32>::zeroed();
    let (outer_pad, outer_hash) = outer_input.split_first_chunk_mut::<16>()?;
    *outer_pad = *opad_key;
    *outer_hash.first_chunk_mut::<16>()? = *inner_hash;
    aes_mmo_hash_with(provider, &*outer_input).ok()
}

/// One AES-MMO compression on the software AES: `hash = E_hash(block) ^ block`
/// (Core R22 Annex B.1.3).
fn software_mmo_compress(hash: &mut AesKey, block: &[u8; 16]) {
    let mut encrypted = Secret::new(*block);
    match SoftwareAes128::new(hash).encrypt_block(&mut encrypted) {
        Ok(()) => {},
        Err(never) => match never {},
    }
    for ((hash_byte, encrypted_byte), block_byte) in hash.iter_mut().zip(encrypted.iter()).zip(block) {
        *hash_byte = encrypted_byte ^ block_byte;
    }
}

/// [`hmac_mmo_with`] on the software AES, for the derivations whose public
/// signature returns the key itself.
///
/// The message is at most 8 bytes (checked at compile time), so the inner
/// hash input (the 16-byte pad and the message) and the outer one (the pad
/// and the inner hash) are hashed block by block with their fixed AES-MMO
/// padding, and no step can fail: the software AES is infallible.
fn software_hmac_mmo<const N: usize>(key: &AesKey, message: &[u8; N]) -> AesKey {
    const { assert!(N <= 8, "the inner AES-MMO padding must fit the message's block") };
    let mut ipad_key = Secret::new([0x36_u8; 16]);
    let mut opad_key = Secret::new([0x5C_u8; 16]);
    for ((ipad, opad), &key_byte) in ipad_key.iter_mut().zip(opad_key.iter_mut()).zip(key) {
        *ipad ^= key_byte;
        *opad ^= key_byte;
    }

    // Inner hash: the pad block, then the message, the 0x80 end mark and the
    // 16-bit bit length (128 + 8 * N, below 256) in one final block.
    let mut inner_hash = Secret::new([0_u8; 16]);
    software_mmo_compress(&mut inner_hash, &ipad_key);
    let mut final_block = Secret::new([0_u8; 16]);
    let mut bit_length = 0x80_u8;
    for (slot, &byte) in final_block.iter_mut().zip(message) {
        *slot = byte;
        bit_length = bit_length.wrapping_add(8);
    }
    if let Some(end_mark) = final_block.get_mut(N) {
        *end_mark = 0x80;
    }
    if let Some(length_low) = final_block.last_mut() {
        *length_low = bit_length;
    }
    software_mmo_compress(&mut inner_hash, &final_block);

    // Outer hash: the pad block, the inner hash, then the padding block of a
    // 256-bit message.
    let mut outer_hash = [0_u8; 16];
    software_mmo_compress(&mut outer_hash, &opad_key);
    software_mmo_compress(&mut outer_hash, &inner_hash);
    let mut padding = [0_u8; 16];
    padding[0] = 0x80;
    padding[14] = 0x01;
    software_mmo_compress(&mut outer_hash, &padding);
    outer_hash
}

#[cfg(test)]
mod ccm_tests {
    use super::*;
    use core::mem::offset_of;

    /// A key-table entry for `partner` holding `[key; 16]`.
    const fn link_key_entry(partner: u8, key: u8, key_type: ApsKeyType) -> ApsLinkKeyEntry {
        ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: [partner; 8],
            key: [key; 16],
            key_type,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x100,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }
    }

    /// Key bytes of the first `slots` (previously initialised) table slots,
    /// including slots past `len()` that removal released.
    fn raw_slot_keys(security: &Context, slots: usize) -> heapless::Vec<AesKey, 4> {
        let base = security.key_table.as_ptr();
        (0..slots)
            .map(|index| {
                let key = base.wrapping_add(index).wrapping_byte_add(offset_of!(ApsLinkKeyEntry, key)).cast::<AesKey>();
                // SAFETY: every inspected slot lies within the inline buffer
                // and was fully initialised by an earlier `add_key`.
                unsafe { key.read() }
            })
            .collect()
    }

    /// Finding F14: removing, clearing or swap-removing link keys wipes the
    /// key material instead of leaving it in released table slots.
    #[test]
    fn removed_link_keys_do_not_linger_in_released_slots() {
        let mut security = Context::new();
        assert_ok!(security.add_key(link_key_entry(1, 0xA1, ApsKeyType::TrustCenterLinkKey)));
        assert_ok!(security.add_key(link_key_entry(2, 0xA2, ApsKeyType::ApplicationLinkKey)));
        assert_ok!(security.add_key(link_key_entry(3, 0xA3, ApsKeyType::TrustCenterLinkKey)));

        // swap_remove of the first entry moves entry 3 into slot 0.
        assert!(security.remove_key(&[1; 8], ApsKeyType::TrustCenterLinkKey), "the key is removed");
        assert!(!raw_slot_keys(&security, 3).contains(&[0xA1; 16]), "the removed key must be wiped");

        security.clear_application_link_keys();
        assert!(!raw_slot_keys(&security, 3).contains(&[0xA2; 16]), "the application key must be wiped");
        assert!(security.find_key(&[3; 8], ApsKeyType::TrustCenterLinkKey).is_some(), "the TC key stays");

        security.clear_keys();
        assert!(!raw_slot_keys(&security, 3).contains(&[0xA3; 16]), "the cleared key must be wiped");
    }

    /// Finding F9: replacing a key value that carries a committed floor marks
    /// the floor stale; verifying a frame under the new key, or re-adding the
    /// same key value, does not.
    #[test]
    fn replay_floor_is_stale_only_after_a_key_value_change() {
        let mut security = Context::new();
        let partner = [7; 8];
        let mut entry = link_key_entry(7, 0x11, ApsKeyType::TrustCenterLinkKey);
        entry.incoming_frame_counter = 50;
        entry.incoming_frame_counter_valid = true;
        assert_ok!(security.add_key(entry.clone()));
        assert_ok!(security.add_key(entry.clone()));
        assert!(!security.incoming_floor_predates_key(&partner, ApsKeyType::TrustCenterLinkKey), "same key value");
        assert!(!security.reset_stale_incoming_floor(&partner, ApsKeyType::TrustCenterLinkKey), "nothing to reset");

        entry.key = [0x22; 16];
        assert_ok!(security.add_key(entry));
        assert!(security.incoming_floor_predates_key(&partner, ApsKeyType::TrustCenterLinkKey), "new key value");
        security.commit_frame_counter(&partner, ApsKeyType::TrustCenterLinkKey, 51);
        assert!(!security.incoming_floor_predates_key(&partner, ApsKeyType::TrustCenterLinkKey), "verified");
        assert!(!security.reset_stale_incoming_floor(&partner, ApsKeyType::TrustCenterLinkKey), "nothing to reset");
        let committed = assert_some!(security.find_key(&partner, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(committed.incoming_frame_counter, 51);
    }

    /// The auxiliary header of [`aps_security_builds_the_expected_nonce`]
    /// read from the wire and turned into its nonce at compile time.
    const _: () = {
        let wire = [0x30, 0x53, 0x50, 0x0B, 0x00, 0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84];
        let parsed = ApsSecurityHeader::parse(&wire);
        assert!(matches!(parsed, Some((_, 13))), "the header length differs");
        if let Some((header, _)) = parsed {
            assert!(
                Context::build_nonce(&header)
                    == [0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84, 0x53, 0x50, 0x0B, 0x00, 0x35],
                "the nonce is built differently at compile time"
            );
        }
        assert!(ApsSecurityHeader::parse(&[0x30, 0x53, 0x50, 0x0B, 0x00, 0xF2]).is_none(), "a cut header parses");
    };

    #[test]
    fn aps_security_builds_the_expected_nonce() {
        let header = ApsSecurityHeader {
            security_control: 0x30,
            frame_counter:    0x000B_5053,
            source_address:   Some([0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84]),
            key_seq_number:   None,
        };
        let expected_nonce = [0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84, 0x53, 0x50, 0x0B, 0x00, 0x35];

        assert_eq!(Context::build_nonce(&header), expected_nonce);
    }

    #[test]
    fn aps_security_matches_the_shared_ccm_golden_vector() {
        let key = [0x4B, 0xAB, 0x0F, 0x17, 0x3E, 0x14, 0x34, 0xA2, 0xD5, 0x72, 0xE1, 0xC1, 0xEF, 0x47, 0x87, 0x82];
        let header = ApsSecurityHeader {
            security_control: 0x30,
            frame_counter:    0x000B_5053,
            source_address:   Some([0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84]),
            key_seq_number:   None,
        };
        let aad = [0x21, 0x95, 0x35, 0x53, 0x50, 0x0B, 0x00, 0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84];
        let plaintext = [
            0x05, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
        ];
        let expected = [
            0xB6, 0x78, 0x43, 0xD6, 0x39, 0xC1, 0x70, 0xF2, 0x0B, 0x53, 0x6F, 0xDA, 0x11, 0xB4, 0x67, 0xCA, 0xAF, 0xEC,
            0xD6, 0xC2, 0x4C, 0xD8, 0x2D, 0xFB, 0xD1, 0xD8, 0x33, 0x8A, 0x1D, 0xBD, 0x15, 0xEE, 0x18, 0x92, 0xAE, 0x51,
            0xAB, 0x41, 0xEB,
        ];

        let encrypted = assert_some!(Context::new().encrypt(&aad, &plaintext, &key, &header), "encrypt");
        assert_eq!(encrypted.as_slice(), expected);
    }

    #[test]
    fn global_key_replay_floor_is_aggregate_and_restorable() {
        let source = [0x33; 8];
        let other = [0x44; 8];
        let key = *Context::new().default_tc_link_key();
        let replay = ApsReplayCounter::from_verified(ApsKeyOrigin::PreconfiguredGlobal, source, &key, 17);

        let mut first = Context::new();
        assert!(first.check_replay_counter(&replay), "the first floor is admitted");
        first.commit_replay_counter(replay);
        assert!(!first.check_replay_counter(&replay), "the committed floor is a replay");
        let other_source = ApsReplayCounter::from_verified(ApsKeyOrigin::PreconfiguredGlobal, other, &key, 1);
        assert!(!first.check_replay_counter(&other_source), "all users of the global key share one replay floor");
        let newer_other = ApsReplayCounter::from_verified(ApsKeyOrigin::PreconfiguredGlobal, other, &key, 18);
        assert!(first.check_replay_counter(&newer_other), "a newer counter is admitted");
        first.commit_replay_counter(newer_other);

        let mut rebooted = Context::new();
        assert!(rebooted.restore_replay_counter(newer_other), "the floor is restored");
        assert!(!rebooted.check_replay_counter(&replay), "the restored floor rejects older counters");
        assert!(!rebooted.check_replay_counter(&other_source), "for every source");
    }

    #[test]
    fn arbitrary_sources_cannot_exhaust_global_replay_domains() {
        let mut security = Context::new();
        let default_key = *security.default_tc_link_key();
        let distributed_key = [0xD7; 16];
        security.set_distributed_security_link_key(distributed_key);

        let established = [0xA5; 8];
        let established_key = [0x5A; 16];
        assert_ok!(security.add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: established,
            key: established_key,
            key_type: ApsKeyType::ApplicationLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 77,
            incoming_frame_counter_valid: true,
        }));

        // More distinct authenticated source addresses than the old table
        // capacity must still consume exactly one slot per global key.
        for counter in 1..=64_u32 {
            let [b0, b1, b2, b3] = counter.to_le_bytes();
            let source = [b0, b1, b2, b3, 0xC0, 0xC0, 0xC0, 0xC0];

            let preconfigured =
                ApsReplayCounter::from_verified(ApsKeyOrigin::PreconfiguredGlobal, source, &default_key, counter);
            assert!(security.check_replay_counter(&preconfigured), "preconfigured counter {counter}");
            security.commit_replay_counter(preconfigured);

            let distributed =
                ApsReplayCounter::from_verified(ApsKeyOrigin::DistributedGlobal, source, &distributed_key, counter);
            assert!(security.check_replay_counter(&distributed), "distributed counter {counter}");
            security.commit_replay_counter(distributed);
        }

        assert_eq!(security.global_replay_table.len(), 2);

        let unseen_source = [0xE1; 8];
        let default_replay =
            ApsReplayCounter::from_verified(ApsKeyOrigin::PreconfiguredGlobal, unseen_source, &default_key, 64);
        let distributed_replay =
            ApsReplayCounter::from_verified(ApsKeyOrigin::DistributedGlobal, unseen_source, &distributed_key, 64);
        assert!(!security.check_replay_counter(&default_replay), "the preconfigured floor holds");
        assert!(!security.check_replay_counter(&distributed_replay), "the distributed floor holds");

        let established_replay = ApsReplayCounter::from_verified(
            ApsKeyOrigin::KeyPair { partner: established, key_type: ApsKeyType::ApplicationLinkKey },
            established,
            &established_key,
            77,
        );
        assert!(
            !security.check_replay_counter(&established_replay),
            "global-domain churn must not weaken an established key-pair floor"
        );
    }

    /// A serialized header parses back to itself, and a buffer too short for
    /// it is left untouched.
    #[test]
    fn security_header_round_trips_through_its_wire_form() {
        let header = ApsSecurityHeader {
            security_control: ApsSecurityHeader::APS_DEFAULT_EXT_NONCE | (KEY_ID_NETWORK_KEY << 3_u32),
            frame_counter:    0x0102_0304,
            source_address:   Some([1, 2, 3, 4, 5, 6, 7, 8]),
            key_seq_number:   Some(9),
        };
        let mut buf = [0_u8; 16];
        assert_eq!(header.serialize(&mut buf), 14);
        let (parsed, consumed) = assert_some!(ApsSecurityHeader::parse(&buf));
        assert_eq!(consumed, 14);
        assert_eq!(
            (parsed.security_control, parsed.frame_counter, parsed.source_address, parsed.key_seq_number),
            (header.security_control, header.frame_counter, header.source_address, header.key_seq_number)
        );
        let mut short = [0_u8; 13];
        assert_eq!(header.serialize(&mut short), 0);
        assert_eq!(short, [0_u8; 13]);
        assert!(ApsSecurityHeader::parse(buf.get(..13).unwrap_or_default()).is_none(), "a truncated header");
    }
}

#[cfg(test)]
mod mmo_tests {
    use super::*;

    /// "`ZigBeeAlliance09`" default global TC link key.
    const ZBA09: AesKey =
        [0x5A, 0x69, 0x67, 0x42, 0x65, 0x65, 0x41, 0x6C, 0x6C, 0x69, 0x61, 0x6E, 0x63, 0x65, 0x30, 0x39];

    /// The key 0x40..=0x4F of the specification's keyed hash vector.
    const KEY_40_4F: AesKey =
        [0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F];

    /// `EmberZNet`'s hashed Trust Center link keys: (root, EUI-64 in
    /// over-the-air order, least-significant byte first as EZSP and
    /// `EmberEUI64` carry it, the key the Trust Center uses for that device).
    ///
    /// Produced by `EmberZNet` 8.2.2 itself (`simplicity_sdk` 2025.6.3): the
    /// x86-64 `zigbee-pro-stack` library's Trust Center link key lookup
    /// (`aps-keys.c`, coordinator, security bitmask with
    /// `TRUST_CENTER_USES_HASHED_LINK_KEY`) after `setInitialSecurityState`
    /// as bellows sends it for a hashed-TCLK backup, run with the SDK's own
    /// security manager and AES-MMO hash, and again from the cortex-m33
    /// library (the NCP's architecture) in an emulator, with identical
    /// results. Values only; no SDK code. The stack treats an all-zero root as
    /// "no Trust Center link key" (APS encryption error); that row's key is
    /// the security manager's derivation (`SL_ZB_SEC_MAN_DERIVED_KEY_TYPE_
    /// TC_HASHED_LINK_KEY`), which every other row matches as well.
    const EMBERZNET_HASHED_TCLK: [(AesKey, [u8; 8], AesKey); 13] = [
        // EUI-64 60:55:F9:00:00:0A:0B:0C
        (KEY_40_4F, [0x0C, 0x0B, 0x0A, 0x00, 0x00, 0xF9, 0x55, 0x60], [
            0x5E, 0x48, 0xA2, 0xD0, 0x01, 0xEB, 0x29, 0xD3, 0x2A, 0xE7, 0x43, 0x56, 0xDE, 0xDA, 0xDB, 0x0C,
        ]),
        // the global key as the root
        (ZBA09, [0x0C, 0x0B, 0x0A, 0x00, 0x00, 0xF9, 0x55, 0x60], [
            0x85, 0x36, 0x30, 0xDA, 0x4E, 0xB9, 0x88, 0xA4, 0x54, 0x10, 0x1B, 0xC6, 0xE9, 0x65, 0xC8, 0xAF,
        ]),
        // Philips (OUI 00:17:88) 00:17:88:01:02:A1:B2:C3
        (SEED, [0xC3, 0xB2, 0xA1, 0x02, 0x01, 0x88, 0x17, 0x00], [
            0x89, 0x4D, 0xB2, 0x3B, 0x28, 0xA4, 0x8C, 0x56, 0x63, 0x39, 0x1D, 0x7D, 0xFF, 0x11, 0x05, 0x5C,
        ]),
        // Silicon Labs OUI, 84:2E:14:FF:FE:0A:0B:0C
        (SEED, [0x0C, 0x0B, 0x0A, 0xFE, 0xFF, 0x14, 0x2E, 0x84], [
            0xFF, 0x5B, 0x23, 0x60, 0x29, 0x3D, 0x50, 0x1E, 0x7C, 0x14, 0x12, 0x64, 0x81, 0xC5, 0x0C, 0xBD,
        ]),
        // all-zero EUI-64
        (BACKUP_ROOT, [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], [
            0x00, 0x80, 0x1D, 0xF1, 0x79, 0xC1, 0x5B, 0x61, 0xAF, 0x24, 0xBA, 0xBA, 0x12, 0x73, 0xE3, 0x61,
        ]),
        // all-FF EUI-64
        (BACKUP_ROOT, [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], [
            0x21, 0x2C, 0xB1, 0xEE, 0x5E, 0xFE, 0xF6, 0x87, 0xC5, 0x8B, 0xF1, 0x51, 0x21, 0x8D, 0x7B, 0x7B,
        ]),
        // pmg24 e2e stock router 00:0B:57:FF:FE:07:91:2E
        (BACKUP_ROOT, [0x2E, 0x91, 0x07, 0xFE, 0xFF, 0x57, 0x0B, 0x00], [
            0x77, 0xD4, 0x90, 0x2E, 0x8B, 0xB2, 0x94, 0xC4, 0x44, 0x5A, 0x6A, 0x43, 0x5F, 0x70, 0x60, 0x15,
        ]),
        // pmg24 e2e stock-era device 00:12:4B:00:6E:00:00:01
        (BACKUP_ROOT, [0x01, 0x00, 0x00, 0x6E, 0x00, 0x4B, 0x12, 0x00], [
            0x23, 0xF6, 0xDF, 0x1B, 0xC8, 0x02, 0x21, 0x22, 0x1D, 0xE5, 0x8D, 0x7C, 0x92, 0xE0, 0xA4, 0xCC,
        ]),
        // pmg24 e2e routed device 00:12:4B:00:6A:00:00:01
        (BACKUP_ROOT, [0x01, 0x00, 0x00, 0x6A, 0x00, 0x4B, 0x12, 0x00], [
            0x4E, 0x2A, 0x28, 0x76, 0x11, 0x2D, 0xCF, 0xF6, 0xBA, 0x8A, 0x4F, 0xF0, 0x1F, 0x94, 0xC8, 0xBA,
        ]),
        // all-zero root, TI OUI (SONOFF) 00:12:4B:00:25:1A:2B:3C
        ([0x00; 16], [0x3C, 0x2B, 0x1A, 0x25, 0x00, 0x4B, 0x12, 0x00], [
            0xAA, 0xC8, 0xD8, 0x27, 0xC4, 0xC4, 0xC3, 0x12, 0x8B, 0x6D, 0x78, 0x62, 0xF8, 0x6B, 0x98, 0x35,
        ]),
        // all-FF root, Ember OUI (IKEA TRADFRI) 00:0D:6F:FF:FE:6B:7C:8D
        ([0xFF; 16], [0x8D, 0x7C, 0x6B, 0xFE, 0xFF, 0x6F, 0x0D, 0x00], [
            0x38, 0x16, 0xE9, 0x79, 0x64, 0x33, 0x7C, 0xAD, 0x4F, 0x6C, 0x8B, 0xC1, 0xF4, 0x69, 0x23, 0xAD,
        ]),
        // TI OUI (SONOFF) 00:12:4B:00:25:1A:2B:3C
        (ZBA09, [0x3C, 0x2B, 0x1A, 0x25, 0x00, 0x4B, 0x12, 0x00], [
            0xB6, 0x31, 0x15, 0xE5, 0x20, 0x07, 0x0C, 0x8E, 0x76, 0x74, 0x9D, 0xF7, 0x73, 0x60, 0x15, 0x90,
        ]),
        // zigbee-runtime's restored-root test device
        ([0x3C; 16], [0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21], [
            0xD4, 0x77, 0x17, 0x7C, 0x1E, 0x27, 0xFA, 0x01, 0x93, 0xBF, 0x03, 0xB7, 0xFC, 0x68, 0x13, 0xAE,
        ]),
    ];

    /// The root of the pmg24 e2e fixture `backup-5846ae9.json`
    /// (`stack_specific.ezsp.hashed_tclk`).
    const BACKUP_ROOT: AesKey =
        [0x7D, 0x33, 0x64, 0xDE, 0xDB, 0xB9, 0x4D, 0x47, 0x17, 0x2B, 0xB4, 0xFC, 0xEA, 0x10, 0x6C, 0x44];

    /// A root as a zigpy backup stores it (byte order of the hex string).
    const SEED: AesKey =
        [0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78, 0x87, 0x96, 0xA5, 0xB4, 0xC3, 0xD2, 0xE1, 0xF0];

    /// Zigbee spec §B.6 reference: HMAC-MMO(ZBA09, 0x00) = Key-Transport Key.
    #[test]
    fn key_transport_key_zba09() {
        let kt = derive_key_transport_key(&ZBA09);
        assert_eq!(kt, [
            0x4B, 0xAB, 0x0F, 0x17, 0x3E, 0x14, 0x34, 0xA2, 0xD5, 0x72, 0xE1, 0xC1, 0xEF, 0x47, 0x87, 0x82,
        ]);
    }

    /// HMAC-MMO(ZBA09, 0x02) = Key-Load Key (verified via pycryptodome).
    #[test]
    fn key_load_key_zba09() {
        let kl = derive_key_load_key(&ZBA09);
        assert_eq!(kl, [
            0xC5, 0xA4, 0x70, 0x35, 0xC3, 0x32, 0xCC, 0xBF, 0x25, 0x15, 0x71, 0xD8, 0xBA, 0xDE, 0xD1, 0x88,
        ]);
    }

    /// Zigbee specification Annex C.6.1 (keyed hash function for message
    /// authentication): key 0x40..=0x4F, message 0xC0.
    #[test]
    fn keyed_hash_specification_vector() {
        assert_eq!(
            hmac_mmo_with(&mut SoftwareAesProvider::new(), &KEY_40_4F, &[0xC0]),
            Some([0x45, 0x12, 0x80, 0x7B, 0xF9, 0x4C, 0xB3, 0x40, 0x0F, 0x0E, 0x2C, 0x25, 0xFB, 0x76, 0xE9, 0x99])
        );
    }

    /// The infallible software keyed hash agrees with the provider-generic
    /// one for every message length the derivations use, and for the
    /// specification vector.
    #[test]
    fn software_keyed_hash_matches_generic() {
        assert_eq!(software_hmac_mmo(&KEY_40_4F, &[0xC0]), [
            0x45, 0x12, 0x80, 0x7B, 0xF9, 0x4C, 0xB3, 0x40, 0x0F, 0x0E, 0x2C, 0x25, 0xFB, 0x76, 0xE9, 0x99,
        ]);
        let message = [0x0C, 0x0B, 0x0A, 0x00, 0x00, 0xF9, 0x55, 0x60];
        for len in 0..=message.len() {
            let generic =
                hmac_mmo_with(&mut SoftwareAesProvider::new(), &ZBA09, message.get(..len).unwrap_or_default());
            let software = match len {
                0 => software_hmac_mmo(&ZBA09, &[]),
                1 => software_hmac_mmo(&ZBA09, &[0x0C]),
                2 => software_hmac_mmo(&ZBA09, &[0x0C, 0x0B]),
                3 => software_hmac_mmo(&ZBA09, &[0x0C, 0x0B, 0x0A]),
                4 => software_hmac_mmo(&ZBA09, &[0x0C, 0x0B, 0x0A, 0x00]),
                5 => software_hmac_mmo(&ZBA09, &[0x0C, 0x0B, 0x0A, 0x00, 0x00]),
                6 => software_hmac_mmo(&ZBA09, &[0x0C, 0x0B, 0x0A, 0x00, 0x00, 0xF9]),
                7 => software_hmac_mmo(&ZBA09, &[0x0C, 0x0B, 0x0A, 0x00, 0x00, 0xF9, 0x55]),
                _ => software_hmac_mmo(&ZBA09, &message),
            };
            assert_eq!(Some(software), generic, "message length {len}");
        }
    }

    /// The derivation is bit-identical to `EmberZNet`'s, through the software
    /// wrapper and through an AES provider (the radio's AES on the NCP).
    #[test]
    fn ezsp_hashed_link_key_matches_emberznet() {
        for (root, device, key) in EMBERZNET_HASHED_TCLK {
            assert_eq!(derive_ezsp_hashed_link_key(&root, &device), key, "root {root:02X?} device {device:02X?}");
            assert_eq!(
                derive_ezsp_hashed_link_key_with(&mut SoftwareAesProvider::new(), &root, &device),
                Some(key),
                "root {root:02X?} device {device:02X?}"
            );
            // The byte order matters: the reversed EUI-64 gives another key.
            let mut reversed = device;
            reversed.reverse();
            if reversed != device {
                assert_ne!(derive_ezsp_hashed_link_key(&root, &reversed), key);
            }
        }
    }

    /// HMAC-MMO(ZBA09, 0x03) = APSME-VERIFY-KEY hash.
    /// Independently verified with pycryptodome after checking the same
    /// implementation against the published 0x00 Key-Transport vector.
    #[test]
    fn verify_key_hash_zba09() {
        let vk = derive_verify_key_hash(&ZBA09);
        assert_eq!(vk, [
            0x1A, 0xB1, 0x28, 0xDF, 0x16, 0x39, 0xA1, 0x24, 0x6A, 0xAB, 0xA7, 0x2A, 0x6A, 0x55, 0x91, 0x24,
        ]);
    }
}

/// The link-key table capacity of the coordinator NCP builds.
#[cfg(test)]
mod key_table_capacity_tests {
    /// Coordinator NCP link-key table (`ncp-capacity`, ZRHP spec 8.9).
    #[cfg(all(feature = "ncp-capacity", not(feature = "ncp-capacity-compact")))]
    mod ncp_capacity {
        use super::super::*;

        /// A Trust Center link key entry for partner number `index`.
        const fn entry(index: u16) -> ApsLinkKeyEntry {
            let [lo, hi] = index.to_le_bytes();
            ApsLinkKeyEntry {
                global_key_fallback: false,
                partner_address: [lo, hi, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A],
                key: [lo; 16],
                key_type: ApsKeyType::TrustCenterLinkKey,
                outgoing_frame_counter: 0,
                outgoing_frame_counter_limit: 0x400,
                incoming_frame_counter: 0,
                incoming_frame_counter_valid: false,
            }
        }

        #[test]
        fn the_link_key_table_holds_256_unique_keys_and_then_refuses() {
            assert_eq!(MAX_KEY_TABLE_ENTRIES, 256);
            let capacity = assert_ok!(u16::try_from(MAX_KEY_TABLE_ENTRIES));
            let mut security = Context::new();
            for index in 0..capacity {
                assert!(security.add_key(entry(index)).is_ok(), "key {index}");
            }
            assert_eq!(security.key_count(), MAX_KEY_TABLE_ENTRIES);
            let last = entry(assert_some!(capacity.checked_sub(1)));
            assert_eq!(
                security.find_key(&last.partner_address, ApsKeyType::TrustCenterLinkKey).map(|found| found.key),
                Some(last.key)
            );
            // Fail closed: a full table refuses a new partner.
            assert!(security.add_key(entry(0x7FFF)).is_err(), "a full table refuses a new partner");
        }
    }

    /// Compact coordinator NCP link-key table (`ncp-capacity-compact`).
    #[cfg(feature = "ncp-capacity-compact")]
    mod ncp_capacity_compact {
        use super::super::*;

        /// A Trust Center link key entry for partner number `index`.
        const fn entry(index: u16) -> ApsLinkKeyEntry {
            let [lo, hi] = index.to_le_bytes();
            ApsLinkKeyEntry {
                global_key_fallback: false,
                partner_address: [lo, hi, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A],
                key: [lo; 16],
                key_type: ApsKeyType::TrustCenterLinkKey,
                outgoing_frame_counter: 0,
                outgoing_frame_counter_limit: 0x400,
                incoming_frame_counter: 0,
                incoming_frame_counter_valid: false,
            }
        }

        #[test]
        fn the_link_key_table_holds_128_unique_keys_and_then_refuses() {
            assert_eq!(MAX_KEY_TABLE_ENTRIES, 128);
            let capacity = assert_ok!(u16::try_from(MAX_KEY_TABLE_ENTRIES));
            let mut security = Context::new();
            for index in 0..capacity {
                assert!(security.add_key(entry(index)).is_ok(), "key {index}");
            }
            assert_eq!(security.key_count(), MAX_KEY_TABLE_ENTRIES);
            assert!(security.add_key(entry(0x7FFF)).is_err(), "a full table refuses a new partner");
        }
    }
}

/// Frames another Zigbee stack secured (a Nordic nRF Connect SDK Trust
/// Center and the devices it admitted, as captured in zigbee-rs/zigbee-rs
/// `zigbee-core` security tests, MIT OR Apache-2.0): this stack's CCM*,
/// nonce and key derivations must open them, and seal their plaintext into
/// the same bytes. Values only.
#[cfg(test)]
mod foreign_stack_vectors {
    use super::*;

    /// "`ZigBeeAlliance09`".
    const ZBA09: AesKey =
        [0x5A, 0x69, 0x67, 0x42, 0x65, 0x65, 0x41, 0x6C, 0x6C, 0x69, 0x61, 0x6E, 0x63, 0x65, 0x30, 0x39];

    /// The network key of the captured network.
    const NETWORK_KEY: AesKey = [0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0, 0, 0, 0, 0, 0, 0, 0];

    /// A Request-Key for a Trust Center link key from the joiner
    /// `A4:C1:38:9C:38:30:01:E5`, APS-secured with the global key (data key,
    /// frame counter 4).
    const REQUEST_KEY: [u8; 21] = [
        0x21, 0x66, // APS header: command, secured
        0x20, 0x04, 0x00, 0x00, 0x00, 0xE5, 0x01, 0x30, 0x38, 0x9C, 0x38, 0xC1, 0xA4, // auxiliary header
        0x1A, 0x31, // ciphertext
        0xA4, 0xD7, 0xF4, 0xD7, // MIC
    ];

    /// The Trust Center's Transport-Key of the network key to that joiner,
    /// under the key-transport key of the global key (frame counter 0).
    const TRANSPORT_NETWORK_KEY: [u8; 54] = [
        0x21, 0x95, // APS header
        0x30, 0x00, 0x00, 0x00, 0x00, 0xE1, 0x52, 0x38, 0x7D, 0xC1, 0x36, 0xCE, 0xF4, // auxiliary header
        0xCC, 0x56, 0x50, 0x5E, 0x07, 0x2D, 0xC5, 0xC1, 0xE8, 0x40, 0xF2, 0xD5, 0xCE, 0x0C, 0xA9, 0x2D, 0x64, 0x23,
        0xCC, 0x0C, 0x56, 0xCC, 0xC4, 0xCC, 0x0F, 0x18, 0xA2, 0xE4, 0x82, 0x88, 0x58, 0x4A, 0x90, 0x3E, 0x00, 0x47,
        0x60, 0xF2, 0x5D, // MIC
    ];

    /// Its Transport-Key of a Trust Center link key, under the key-load key
    /// of the global key (frame counter 1).
    const TRANSPORT_LINK_KEY: [u8; 53] = [
        0x21, 0x97, // APS header
        0x38, 0x01, 0x00, 0x00, 0x00, 0xE1, 0x52, 0x38, 0x7D, 0xC1, 0x36, 0xCE, 0xF4, // auxiliary header
        0xE0, 0x4B, 0x37, 0xDB, 0x35, 0xC7, 0x13, 0x41, 0x71, 0xF0, 0xDF, 0xDB, 0x22, 0xA5, 0xA1, 0x65, 0xBF, 0xFE,
        0x41, 0x5A, 0xB2, 0x5F, 0xD9, 0x85, 0x79, 0x92, 0x5A, 0xD4, 0xE6, 0x48, 0xFA, 0x06, 0xFB, 0x11, 0xB7, 0xC9,
        0x04, 0x3E, // MIC
    ];

    /// The APS header of `frame` (two bytes: a command frame), its
    /// auxiliary header (the authenticated data, with the security level the
    /// frame was secured at) and the ciphertext with its MIC.
    fn split(frame: &[u8]) -> Option<(heapless::Vec<u8, 32>, ApsSecurityHeader, &[u8])> {
        let (header, len) = ApsSecurityHeader::parse(frame.get(2..)?)?;
        let mut aad = heapless::Vec::from_slice(frame.get(..len.checked_add(2)?)?).ok()?;
        let control = aad.get_mut(2)?;
        *control = (*control & !0x07) | SEC_LEVEL_ENC_MIC_32;
        Some((aad, header, frame.get(len.checked_add(2)?..)?))
    }

    /// `frame` opened with `key` and sealed again: the plaintext, when the
    /// sealed bytes are `frame`'s.
    fn reseal(frame: &[u8], key: &AesKey) -> Option<heapless::Vec<u8, 128>> {
        let (aad, header, ciphertext) = split(frame)?;
        let context = Context::new();
        let plaintext = context.decrypt(&aad, ciphertext, key, &header)?;
        let sealed = context.encrypt(&aad, &plaintext, key, &header)?;
        (sealed.as_slice() == ciphertext).then_some(plaintext)
    }

    #[test]
    fn a_foreign_request_key_opens_under_the_global_key() {
        let plaintext = assert_some!(reseal(&REQUEST_KEY, &ZBA09));
        // Request-Key (0x08) for a Trust Center link key (0x04).
        assert_eq!(plaintext.as_slice(), [0x08, 0x04]);
        let mut tampered = REQUEST_KEY;
        if let Some(last) = tampered.last_mut() {
            *last ^= 1;
        }
        assert_eq!(reseal(&tampered, &ZBA09), None, "a changed MIC fails");
    }

    #[test]
    fn a_foreign_network_key_transport_opens_under_the_key_transport_key() {
        assert_eq!(ApsSecurityHeader::key_identifier(0x30), KEY_ID_KEY_TRANSPORT);
        assert_eq!(reseal(&TRANSPORT_NETWORK_KEY, &ZBA09), None, "not under the link key itself");
        let plaintext = assert_some!(reseal(&TRANSPORT_NETWORK_KEY, &derive_key_transport_key(&ZBA09)));
        // Transport-Key (0x05) of a network key (0x01), sequence 0, to the
        // joiner, from the Trust Center.
        let (head, rest) = plaintext.split_at(2);
        assert_eq!(head, [0x05, 0x01]);
        assert_eq!(rest.get(..16), Some(NETWORK_KEY.as_slice()));
        assert_eq!(rest.get(16), Some(&0));
        assert_eq!(rest.get(17..25), Some([0xE5, 0x01, 0x30, 0x38, 0x9C, 0x38, 0xC1, 0xA4].as_slice()));
        assert_eq!(rest.get(25..33), Some([0xE1, 0x52, 0x38, 0x7D, 0xC1, 0x36, 0xCE, 0xF4].as_slice()));
    }

    #[test]
    fn a_foreign_link_key_transport_opens_under_the_key_load_key() {
        assert_eq!(ApsSecurityHeader::key_identifier(0x38), KEY_ID_KEY_LOAD);
        assert_eq!(reseal(&TRANSPORT_LINK_KEY, &derive_key_transport_key(&ZBA09)), None);
        let plaintext = assert_some!(reseal(&TRANSPORT_LINK_KEY, &derive_key_load_key(&ZBA09)));
        // Transport-Key (0x05) of a Trust Center link key (0x04).
        assert_eq!(plaintext.get(..2), Some([0x05, 0x04].as_slice()));
        assert_eq!(plaintext.len(), 34, "command, key type, key, destination, source");
    }
}
