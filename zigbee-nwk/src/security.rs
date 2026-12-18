//! NWK layer security — AES-128-CCM* encryption/decryption.
//!
//! Zigbee PRO uses NWK-level security for ALL routed frames:
//! - Security Level 5: ENC-MIC-32 (AES-128-CCM* with 4-byte MIC)
//! - Network key shared by all devices in the network
//! - Frame counter for replay protection
//!
//! MAC-level security is NOT used for normal Zigbee 3.0 data frames.

use core::mem;
use zigbee_crypto::{
    ForwardAesProvider,
    SoftwareAesProvider,
    ccm_star_decrypt_with,
    ccm_star_encrypt_with,
    key_fingerprint,
};
use zigbee_types::IeeeAddress;

/// Maximum number of network keys we can store (current + previous).
pub const MAX_NETWORK_KEYS: usize = 2;

/// Incoming NWK replay floors kept at once.
#[cfg(feature = "router")]
pub const MAX_FRAME_COUNTER_ENTRIES: usize = crate::ncp_capacity_tier(64, 192, 96);

/// Incoming NWK replay floors kept at once.
#[cfg(not(feature = "router"))]
pub const MAX_FRAME_COUNTER_ENTRIES: usize = 16;

/// Default silence, in seconds, after which a router may evict a replay
/// floor that is neither its parent's nor a child's (one hour).
#[cfg(feature = "router")]
pub const DEFAULT_REPLAY_STALE_SECS: u16 = 3_600;

/// Serialized length of the NWK security auxiliary header.
///
/// security control (1) + frame counter (4) + source IEEE (8) + key sequence
/// (1).
pub const NWK_AUX_HEADER_LEN: usize = 14;

/// The 128-bit key type of NWK security (the crypto crate's).
pub type AesKey = zigbee_crypto::AesKey;

/// Outcome of checking an incoming NWK frame counter before MIC verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplayAdmission {
    /// The counter is newer than the recorded floor, or a new source fits.
    Fresh,
    /// The counter is not strictly greater than the recorded floor.
    Replay,
    /// A new source cannot be recorded without forgetting a protected or
    /// recently heard floor, so it is refused (fail closed).
    TableFull,
}

/// NWK security material for one key.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NetworkKeyEntry {
    /// Whether this key is active.
    pub active:     bool,
    /// The 128-bit network key.
    pub key:        AesKey,
    /// Key sequence number (0-255).
    pub seq_number: u8,
}

/// Durable identity and floor of one NWK incoming replay domain.
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[non_exhaustive]
pub struct NwkReplayCounter {
    /// The highest counter verified from the source.
    pub counter:         u32,
    /// Fingerprint of the network key the counter was verified under.
    pub key_fingerprint: u32,
    /// Sequence number of that network key.
    pub key_sequence:    u8,
    /// The sender's IEEE address.
    pub source:          IeeeAddress,
}

impl NwkReplayCounter {
    /// Capture the durable identity and floor of a successfully verified
    /// incoming NWK frame.
    #[inline]
    #[must_use = "MUSTUSE"]
    pub const fn from_verified(source: IeeeAddress, key_sequence: u8, key: &AesKey, counter: u32) -> Self {
        Self { counter, key_fingerprint: key_fingerprint(key), key_sequence, source }
    }

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(counter: u32, key_fingerprint: u32, key_sequence: u8, source: IeeeAddress) -> Self {
        Self { counter, key_fingerprint, key_sequence, source }
    }
}

/// NWK security auxiliary header (prepended to encrypted NWK payload).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NwkSecurityHeader {
    /// Frame counter (32-bit, for replay protection).
    pub frame_counter:    u32,
    /// Key sequence number.
    pub key_seq_number:   u8,
    /// Security control field.
    pub security_control: u8,
    /// Source IEEE address (64-bit — identifies key origin).
    pub source_address:   IeeeAddress,
}

impl NwkSecurityHeader {
    /// Security control field value for standard Zigbee (`0x2D`):
    /// Security Level = 5 (ENC-MIC-32), Key Identifier = 1 (Network Key),
    /// Extended Nonce = 1 (source address present in aux header).
    ///
    /// Per Zigbee PRO R22 §4.5.1.1: extended nonce SHALL be set to 1.
    pub const ZIGBEE_DEFAULT: u8 = 0x05 | (0x01 << 3_u32) | (1 << 5_u32);

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        frame_counter: u32,
        key_seq_number: u8,
        security_control: u8,
        source_address: IeeeAddress,
    ) -> Self {
        Self { frame_counter, key_seq_number, security_control, source_address }
    }

    /// Parse an auxiliary header from the start of `data`, with the number
    /// of bytes it took ([`NWK_AUX_HEADER_LEN`]); `None` when `data` is
    /// shorter.
    #[inline]
    #[must_use = "the header is only parsed"]
    pub const fn parse(data: &[u8]) -> Option<(Self, usize)> {
        let (&[security_control], after_control) = data.split_first_chunk::<1>()?;
        let (frame_counter, after_counter) = after_control.split_first_chunk::<4>()?;
        let (source_address, after_source) = after_counter.split_first_chunk::<8>()?;
        let &key_seq_number = after_source.first()?;
        Some((
            Self {
                frame_counter: u32::from_le_bytes(*frame_counter),
                key_seq_number,
                security_control,
                source_address: *source_address,
            },
            NWK_AUX_HEADER_LEN,
        ))
    }

    /// Write the header to the start of `buf`; returns its length
    /// ([`NWK_AUX_HEADER_LEN`]), or 0, writing nothing, when `buf` is shorter.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> usize {
        let Some(out) = buf.first_chunk_mut::<NWK_AUX_HEADER_LEN>() else {
            return 0;
        };
        *out = self.to_bytes();
        NWK_AUX_HEADER_LEN
    }

    /// The header's wire bytes: security control, frame counter, source
    /// address and key sequence number.
    const fn to_bytes(&self) -> [u8; NWK_AUX_HEADER_LEN] {
        let [c0, c1, c2, c3] = self.frame_counter.to_le_bytes();
        let [a0, a1, a2, a3, a4, a5, a6, a7] = self.source_address;
        [self.security_control, c0, c1, c2, c3, a0, a1, a2, a3, a4, a5, a6, a7, self.key_seq_number]
    }

    /// `true` when the over-the-air security control names the network key
    /// (key identifier 1) with the extended nonce, i.e. the only NWK-layer
    /// form R22 §4.3.1.2 / §4.5.1.1 allows. The security level bits are
    /// ignored because they are zeroed on the air (§4.3.1.1 step 6).
    #[inline]
    #[must_use = "the header is only inspected"]
    pub const fn uses_network_key_with_extended_nonce(&self) -> bool {
        self.security_control & !0x07 == Self::ZIGBEE_DEFAULT & !0x07
    }
}

/// NWK security context — manages keys, frame counters, encryption.
pub struct Context {
    /// A receive-triggered activation must be checkpointed before this key
    /// can secure outgoing traffic. Survives a failed lifecycle transaction;
    /// clearing the security context (leave/reset) also clears this gate.
    activation_pending:         bool,
    /// Incoming frame counter table (for replay protection).
    /// Maps source IEEE address and network-key sequence to the last counter.
    ///
    /// This table is the *only* authority for incoming NWK replay floors:
    /// they are deliberately not persisted (see `docs/book/src/advanced/
    /// nv-storage.md`). It therefore never forgets a floor under capacity
    /// pressure — see [`Self::check_frame_counter_reserving`].
    frame_counter_table:        heapless::Vec<FrameCounterEntry, MAX_FRAME_COUNTER_ENTRIES>,
    /// The retained previous key has given up at least one replay floor to
    /// make room for a current-key source, so it admits no new sources until
    /// the installed key set changes. A reclaimed source can then never be
    /// re-admitted at an old counter.
    #[cfg(feature = "router")]
    previous_key_replay_sealed: bool,
    /// The active network key (or, before activation, the only installed
    /// one).
    primary:                    Option<NetworkKeyEntry>,
    /// Silence after which an unprotected floor may be evicted to admit a
    /// new source (see [`Self::set_replay_stale_timeout_secs`]).
    #[cfg(feature = "router")]
    replay_stale_secs:          u16,
    /// The inactive key: a staged future key or the previous key retained
    /// after a switch.
    secondary:                  Option<NetworkKeyEntry>,
    /// Sequence number installed by Transport-Key but not yet activated.
    staged_key_sequence:        Option<u8>,
}

/// The incoming replay floor of one `(source, key_sequence)` domain.
#[derive(Debug, Clone)]
struct FrameCounterEntry {
    /// The highest counter verified from the source under the key.
    counter:      u32,
    /// Sequence number of the network key.
    key_sequence: u8,
    /// Seconds since this floor last advanced (saturating). Fits the
    /// structure's padding, so routers pay no RAM for it.
    #[cfg(feature = "router")]
    silent_secs:  u16,
    /// The sender's IEEE address.
    source:       IeeeAddress,
}

impl FrameCounterEntry {
    /// Whether this is the floor of `(source, key_sequence)`.
    const fn is(&self, source: IeeeAddress, key_sequence: u8) -> bool {
        self.source == source && self.key_sequence == key_sequence
    }
}

/// Where a new replay domain may find room in a full router table.
#[cfg(feature = "router")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NewDomainRoom {
    /// Free slots only: there is no previous key, or the newcomer belongs to
    /// it.
    FreeSlots,
    /// Free slots, or a floor of the retained previous key with this
    /// sequence number.
    ReclaimFrom(u8),
    /// None: the newcomer belongs to the retained previous key, which is
    /// sealed.
    Sealed,
}

impl Context {
    /// Activate only a staged, strictly newer network key by sequence number.
    ///
    /// Repeating the active sequence is an idempotent success. A retained
    /// previous key is never a Switch-Key target, including after a duplicate
    /// Transport-Key delivery; sequence recency includes 255 -> 0 wrap.
    #[inline]
    pub fn activate_network_key(&mut self, seq_number: u8) -> bool {
        if self.primary.as_ref().is_some_and(|entry| entry.seq_number == seq_number) {
            self.mark_primary_active();
            return true;
        }
        if self.staged_key_sequence != Some(seq_number)
            || !self.active_key().is_some_and(|active| Self::key_sequence_is_newer(seq_number, active.seq_number))
        {
            return false;
        }
        if self.secondary.as_ref().is_some_and(|entry| entry.seq_number == seq_number) {
            self.switch_to_secondary();
            return true;
        }
        false
    }

    /// Activate only a staged, strictly newer key after receive admission,
    /// replay checking and MIC verification. A retained previous key is not
    /// an activation candidate, even if its sequence is numerically larger.
    pub(crate) fn activate_received_key(&mut self, seq_number: u8) -> bool {
        // Unlike an explicit Switch-Key, observing the already-active key
        // must not report a new activation or acquire a fresh transmit fence.
        self.staged_key_sequence == Some(seq_number) && self.activate_network_key(seq_number)
    }

    /// Whether a receive-triggered key activation still has to be
    /// checkpointed before the key may secure outgoing traffic.
    pub(crate) const fn activation_pending(&self) -> bool { self.activation_pending }

    /// Get the active network key.
    #[inline]
    #[must_use = "the key is only looked up"]
    pub fn active_key(&self) -> Option<&NetworkKeyEntry> { self.primary.as_ref().filter(|entry| entry.active) }

    /// Advance the silence of every recorded floor by `elapsed_secs`.
    ///
    /// Called from the router's once-per-second NWK maintenance; a commit
    /// resets the floor's silence to zero.
    #[cfg(feature = "router")]
    #[inline]
    pub fn age_replay_floors(&mut self, elapsed_secs: u16) {
        for entry in &mut self.frame_counter_table {
            entry.silent_secs = entry.silent_secs.saturating_add(elapsed_secs);
        }
    }

    /// Build CCM* nonce from security header.
    /// Nonce = `source_address(8)` || `frame_counter(4)` ||
    /// `security_control(1)`.
    ///
    /// Per Zigbee spec §4.3.1.2: the `SecurityLevel` in the nonce must use the
    /// ACTUAL security level (5 = ENC-MIC-32), not the OTA value (always 0).
    const fn build_nonce(header: &NwkSecurityHeader) -> [u8; 13] {
        let [a0, a1, a2, a3, a4, a5, a6, a7] = header.source_address;
        let [c0, c1, c2, c3] = header.frame_counter.to_le_bytes();
        // Replace OTA security level (0) with actual level (5 = ENC-MIC-32)
        let actual_control = (header.security_control & !0x07) | 0x05;
        [a0, a1, a2, a3, a4, a5, a6, a7, c0, c1, c2, c3, actual_control]
    }

    /// Check incoming frame counter (replay protection) WITHOUT committing.
    /// Returns true if the frame counter is valid (newer than last seen).
    /// Call `commit_frame_counter()` AFTER successful MIC verification.
    #[inline]
    #[must_use = "the counter is only checked"]
    pub fn check_frame_counter(&self, source: &IeeeAddress, counter: u32) -> bool {
        let key_sequence = self.active_key().map_or(0, |entry| entry.seq_number);
        self.check_frame_counter_for_key(source, key_sequence, counter)
    }

    /// Check an incoming counter in the replay domain of one network key.
    ///
    /// Conservative form of the admission check: no slots are reserved and
    /// no floor counts as evictable, so a full table refuses a new domain.
    #[inline]
    #[must_use = "the counter is only checked"]
    pub fn check_frame_counter_for_key(&self, source: &IeeeAddress, key_sequence: u8, counter: u32) -> bool {
        #[cfg(feature = "router")]
        let admission = self.check_frame_counter_reserving(source, key_sequence, counter, || 0, |_| true);
        #[cfg(not(feature = "router"))]
        let admission = self.replay_admission(source, key_sequence, counter, None);
        admission == ReplayAdmission::Fresh
    }

    /// Check an incoming counter WITHOUT committing it (router build).
    ///
    /// A known `(source, key_sequence)` domain admits only a strictly greater
    /// counter (R22 §4.3.1.2). An unknown domain is admitted only while the
    /// table can record its floor: a free slot, a reclaimable floor of the
    /// retained *previous* key, or a stale floor (see
    /// [`Self::commit_frame_counter_for_key_protecting`]). More than
    /// `reserved()` such slots must remain, so the caller keeps room for its
    /// parent and children (`reserved` is only evaluated for a new domain).
    ///
    /// `protect` names the sources whose floors are never evicted (the
    /// parent and children). A new domain that does not fit is refused with
    /// [`ReplayAdmission::TableFull`] (fail closed).
    #[cfg(feature = "router")]
    #[inline]
    pub fn check_frame_counter_reserving<Reserved, Protect>(
        &self,
        source: &IeeeAddress,
        key_sequence: u8,
        counter: u32,
        reserved: Reserved,
        protect: Protect,
    ) -> ReplayAdmission
    where
        Reserved: FnOnce() -> usize,
        Protect: Fn(&IeeeAddress) -> bool,
    {
        if let Some(entry) = self.frame_counter_table.iter().find(|entry| entry.is(*source, key_sequence)) {
            return if counter > entry.counter { ReplayAdmission::Fresh } else { ReplayAdmission::Replay };
        }
        let reclaim_from = match self.new_domain_room(key_sequence) {
            NewDomainRoom::Sealed => return ReplayAdmission::TableFull,
            NewDomainRoom::FreeSlots => None,
            NewDomainRoom::ReclaimFrom(previous) => Some(previous),
        };
        let reclaimable = reclaim_from.map_or(0, |previous| {
            self.frame_counter_table.iter().filter(|entry| entry.key_sequence == previous).count()
        });
        let available =
            MAX_FRAME_COUNTER_ENTRIES.saturating_sub(self.frame_counter_table.len()).saturating_add(reclaimable);
        let needed = reserved();
        if available > needed {
            return ReplayAdmission::Fresh;
        }
        // Only now pay for the protection lookups: count stale floors (other
        // than the reclaimable ones already counted) until enough are found.
        let stale = self
            .frame_counter_table
            .iter()
            .filter(|entry| {
                Some(entry.key_sequence) != reclaim_from
                    && entry.silent_secs >= self.replay_stale_secs
                    && !protect(&entry.source)
            })
            .take(needed.saturating_add(1).saturating_sub(available))
            .count();
        if available.saturating_add(stale) > needed { ReplayAdmission::Fresh } else { ReplayAdmission::TableFull }
    }

    /// Drop the replay floors recorded under `key_sequence`.
    fn clear_frame_counters_for_key(&mut self, key_sequence: u8) {
        self.frame_counter_table.retain(|entry| entry.key_sequence != key_sequence);
    }

    /// Clear all incoming replay state for one device identity.
    #[inline]
    pub fn clear_frame_counters_for_source(&mut self, source: &IeeeAddress) {
        self.frame_counter_table.retain(|entry| entry.source != *source);
    }

    /// Drop all live NWK keys and their replay state before a Trust Center
    /// rejoin waits for the current key under APS link-key protection.
    #[inline]
    pub fn clear_network_keys(&mut self) {
        self.primary = None;
        self.secondary = None;
        self.staged_key_sequence = None;
        self.activation_pending = false;
        self.frame_counter_table.clear();
        self.installed_keys_changed();
    }

    /// Commit frame counter after successful MIC verification.
    /// Must only be called after decrypt/verify succeeds.
    #[inline]
    pub fn commit_frame_counter(&mut self, source: &IeeeAddress, counter: u32) -> bool {
        let key_sequence = self.active_key().map_or(0, |entry| entry.seq_number);
        self.commit_frame_counter_for_key(source, key_sequence, counter)
    }

    /// Commit a verified counter in the replay domain of one network key.
    ///
    /// Returns `false`, recording nothing, when a new domain does not fit.
    /// No floor is evicted by this form; see
    /// `commit_frame_counter_for_key_protecting` on routers.
    #[inline]
    pub fn commit_frame_counter_for_key(&mut self, source: &IeeeAddress, key_sequence: u8, counter: u32) -> bool {
        #[cfg(feature = "router")]
        {
            self.commit_frame_counter_for_key_protecting(source, key_sequence, counter, |_| true)
        }
        #[cfg(not(feature = "router"))]
        {
            self.commit_frame_counter_for_key_with_parent(source, key_sequence, counter, None)
        }
    }

    /// Commit a verified counter, making room for a new domain if needed
    /// (router build).
    ///
    /// Returns `false`, recording nothing, when a new domain does not fit.
    /// A full table makes room, in order, by:
    /// 1. giving up a floor of the retained previous key (never the active or a
    ///    staged key), then sealing that key against new sources so the
    ///    reclaimed source cannot be re-admitted under it;
    /// 2. evicting the longest-silent floor whose source has been silent for at
    ///    least the stale timeout and that `protect` does not claim (the NWK
    ///    layer protects its parent and children).
    ///
    /// An evicted source re-enters at whatever counter it next presents, so
    /// frames it sent before falling silent could be replayed once. The
    /// window is limited to neighbours unheard for the whole timeout.
    #[cfg(feature = "router")]
    #[inline]
    pub fn commit_frame_counter_for_key_protecting<Protect>(
        &mut self,
        source: &IeeeAddress,
        key_sequence: u8,
        counter: u32,
        protect: Protect,
    ) -> bool
    where
        Protect: Fn(&IeeeAddress) -> bool,
    {
        if let Some(entry) = self.frame_counter_table.iter_mut().find(|entry| entry.is(*source, key_sequence)) {
            entry.counter = entry.counter.max(counter);
            entry.silent_secs = 0;
            return true;
        }
        let reclaim_from = match self.new_domain_room(key_sequence) {
            NewDomainRoom::Sealed => {
                log::warn!("[NWK] Replay table: previous key sealed \u{2014} refusing a new source");
                return false;
            },
            NewDomainRoom::FreeSlots => None,
            NewDomainRoom::ReclaimFrom(previous) => Some(previous),
        };
        let floor = FrameCounterEntry { counter, key_sequence, silent_secs: 0, source: *source };
        if self.frame_counter_table.push(floor.clone()).is_ok() {
            return true;
        }
        if let Some(slot) = reclaim_from
            .and_then(|previous| self.frame_counter_table.iter_mut().find(|entry| entry.key_sequence == previous))
        {
            log::warn!("[NWK] Replay table full \u{2014} retiring a previous-key floor");
            *slot = floor;
            self.previous_key_replay_sealed = true;
            return true;
        }
        let stale_secs = self.replay_stale_secs;
        let Some(slot) = self
            .frame_counter_table
            .iter_mut()
            .filter(|entry| entry.silent_secs >= stale_secs && !protect(&entry.source))
            .max_by_key(|entry| entry.silent_secs)
        else {
            log::warn!("[NWK] Replay table full \u{2014} refusing a new source");
            return false;
        };
        log::warn!("[NWK] Replay table full \u{2014} evicting a floor silent for {}s", slot.silent_secs);
        *slot = floor;
        true
    }

    /// Commit a verified counter, keeping one slot for the parent
    /// (end-device build).
    ///
    /// Returns `false`, recording nothing, when a new domain does not fit the
    /// rule of [`Self::replay_admission`]. When the table is full, a new
    /// domain of `parent` replaces the earliest-admitted floor of any other
    /// source; the parent's own floors are never replaced.
    ///
    /// The replaced source re-enters at whatever counter it next presents,
    /// so one earlier frame of it could be replayed. An end device receives
    /// unicasts only through its parent, so this is limited to broadcasts
    /// heard directly from other neighbours.
    #[cfg(not(feature = "router"))]
    #[inline]
    pub fn commit_frame_counter_for_key_with_parent(
        &mut self,
        source: &IeeeAddress,
        key_sequence: u8,
        counter: u32,
        parent: Option<&IeeeAddress>,
    ) -> bool {
        if let Some(entry) = self.frame_counter_table.iter_mut().find(|entry| entry.is(*source, key_sequence)) {
            entry.counter = entry.counter.max(counter);
            return true;
        }
        // A refusal is reported by the caller (`replay_table_full`).
        if !self.leaf_admits_new_domain(*source, key_sequence, parent) {
            return false;
        }
        // Only the parent is admitted to a full table, and only when a floor
        // of another source exists; insertion order makes the first such
        // floor the earliest admitted.
        if self.frame_counter_table.is_full()
            && let Some(index) = self.frame_counter_table.iter().position(|entry| entry.source != *source)
        {
            log::warn!("[NWK] Replay table full \u{2014} parent replaces the oldest other floor");
            self.frame_counter_table.remove(index);
        }
        self.frame_counter_table.push(FrameCounterEntry { counter, key_sequence, source: *source }).is_ok()
    }

    /// Decrypt a NWK frame payload (software-AES wrapper over
    /// [`Self::decrypt_with`]).
    #[inline]
    #[must_use = "the payload is only decrypted"]
    pub fn decrypt(
        &self,
        nwk_header: &[u8],
        ciphertext: &[u8],
        key: &AesKey,
        security_header: &NwkSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>> {
        self.decrypt_with(&mut SoftwareAesProvider::new(), nwk_header, ciphertext, key, security_header)
    }

    /// Decrypt and verify a NWK frame payload using CCM* keyed by `provider`.
    ///
    /// Returns `None` on a MIC mismatch (forged/tampered frame) **and** on a
    /// hardware AES failure — both are hard failures with no software
    /// fall-back. The caller must not commit the replay frame counter unless
    /// this returns `Some`.
    #[inline]
    pub fn decrypt_with<P>(
        &self,
        provider: &mut P,
        nwk_header: &[u8],
        ciphertext: &[u8],
        key: &AesKey,
        security_header: &NwkSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>>
    where
        P: ForwardAesProvider,
    {
        let nonce = Self::build_nonce(security_header);
        let mut cipher = provider.forward_cipher(key);
        ccm_star_decrypt_with(&mut cipher, &nonce, nwk_header, ciphertext).unwrap_or_else(|_hardware_error| {
            log::error!("[NWK] Hardware AES decrypt failed; dropping frame");
            None
        })
    }

    /// Encrypt a NWK frame payload using AES-128-CCM*.
    ///
    /// # Arguments
    /// * `nwk_header` - Serialized NWK header (used as 'a' in CCM*)
    /// * `payload` - Plaintext NWK payload to encrypt
    /// * `key` - Network key to use
    /// * `security_header` - Security auxiliary header
    ///
    /// Returns: encrypted payload + 4-byte MIC appended.
    ///
    /// Software-AES wrapper over [`Self::encrypt_with`] — used by host tests
    /// and any caller without a platform. The embedded data path uses
    /// [`Self::encrypt_with`] with the MAC so a hardware AES backend can
    /// serve CCM*.
    #[inline]
    #[must_use = "the payload is only encrypted"]
    pub fn encrypt(
        &self,
        nwk_header: &[u8],
        payload: &[u8],
        key: &AesKey,
        security_header: &NwkSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>> {
        self.encrypt_with(&mut SoftwareAesProvider::new(), nwk_header, payload, key, security_header)
    }

    /// Encrypt a NWK frame payload using CCM* keyed by `provider`.
    ///
    /// The forward AES permutation comes from `provider.forward_cipher(key)`,
    /// which is the software core by default and a hardware accelerator on
    /// platforms that override [`ForwardAesProvider::forward_cipher`]. A
    /// hardware AES failure is surfaced as `None` (the caller reports
    /// `BadCcmOutput`) rather than silently retried in software.
    #[inline]
    pub fn encrypt_with<P>(
        &self,
        provider: &mut P,
        nwk_header: &[u8],
        payload: &[u8],
        key: &AesKey,
        security_header: &NwkSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>>
    where
        P: ForwardAesProvider,
    {
        let nonce = Self::build_nonce(security_header);
        // AES-128-CCM* encryption with:
        // - M=4 (MIC length)
        // - a = nwk_header || security_header (authenticated but not encrypted)
        // - m = payload (encrypted and authenticated)
        let mut cipher = provider.forward_cipher(key);
        ccm_star_encrypt_with(&mut cipher, &nonce, nwk_header, payload).unwrap_or_else(|_hardware_error| {
            log::error!("[NWK] Hardware AES encrypt failed; dropping frame");
            None
        })
    }

    /// Whether `(source, key_sequence)` already has a recorded floor.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn has_frame_counter_for_key(&self, source: &IeeeAddress, key_sequence: u8) -> bool {
        self.frame_counter_table.iter().any(|entry| entry.is(*source, key_sequence))
    }

    /// The installed keys, active one first.
    fn installed_keys(&self) -> impl Iterator<Item = &NetworkKeyEntry> {
        self.primary.iter().chain(self.secondary.iter())
    }

    /// The installed key set changed: keep only the replay floors of the
    /// installed keys, and re-open the retained previous key to new replay
    /// sources.
    fn installed_keys_changed(&mut self) {
        let primary_sequence = self.primary.as_ref().map(|entry| entry.seq_number);
        let secondary_sequence = self.secondary.as_ref().map(|entry| entry.seq_number);
        self.frame_counter_table.retain(|entry| {
            Some(entry.key_sequence) == primary_sequence || Some(entry.key_sequence) == secondary_sequence
        });
        #[cfg(feature = "router")]
        {
            self.previous_key_replay_sealed = false;
        }
    }

    /// Find key by sequence number.
    #[inline]
    #[must_use = "the key is only looked up"]
    pub fn key_by_seq(&self, seq: u8) -> Option<&NetworkKeyEntry> {
        self.installed_keys().find(|entry| entry.seq_number == seq)
    }

    /// Whether any currently installed NWK key uses `key_fingerprint`.
    #[inline]
    #[must_use = "the keys are only queried"]
    pub fn key_fingerprint_is_live(&self, fingerprint: u32) -> bool {
        self.installed_keys().any(|entry| key_fingerprint(&entry.key) == fingerprint)
    }

    /// Strict serial-number recency: 255 -> 0 advances; the ambiguous
    /// half-window is deliberately not eligible for activation.
    const fn key_sequence_is_newer(candidate: u8, active: u8) -> bool {
        let delta = candidate.wrapping_sub(active);
        delta != 0 && delta < 0x80
    }

    /// Whether a new `(source, key_sequence)` domain fits the end-device
    /// table under the parent-slot rule of [`Self::replay_admission`].
    #[cfg(not(feature = "router"))]
    fn leaf_admits_new_domain(&self, source: IeeeAddress, key_sequence: u8, parent: Option<&IeeeAddress>) -> bool {
        let free = MAX_FRAME_COUNTER_ENTRIES.saturating_sub(self.frame_counter_table.len());
        match parent {
            Some(parent_address) if *parent_address == source => {
                free > 0 || self.frame_counter_table.iter().any(|entry| entry.source != *parent_address)
            },
            Some(parent_address) => {
                let parent_slot = usize::from(!self.has_frame_counter_for_key(parent_address, key_sequence));
                free > parent_slot
            },
            None => free > 0,
        }
    }

    /// Make the primary key the active one and the secondary inactive.
    const fn mark_primary_active(&mut self) {
        if let Some(active) = self.primary.as_mut() {
            active.active = true;
        }
        if let Some(previous) = self.secondary.as_mut() {
            previous.active = false;
        }
    }

    /// A security context without keys or replay floors.
    #[inline]
    #[must_use = "the context is only built"]
    pub const fn new() -> Self {
        Self {
            activation_pending: false,
            frame_counter_table: heapless::Vec::new(),
            #[cfg(feature = "router")]
            previous_key_replay_sealed: false,
            primary: None,
            #[cfg(feature = "router")]
            replay_stale_secs: DEFAULT_REPLAY_STALE_SECS,
            secondary: None,
            staged_key_sequence: None,
        }
    }

    /// Where a new domain under `key_sequence` may find room.
    ///
    /// The retained previous key is the secondary key unless that is a staged
    /// future key. A newcomer of the previous key takes free slots only, and
    /// none once the key is sealed; any other newcomer may also reclaim a
    /// floor of the previous key when the table is full.
    #[cfg(feature = "router")]
    fn new_domain_room(&self, key_sequence: u8) -> NewDomainRoom {
        let previous = self
            .secondary
            .as_ref()
            .map(|entry| entry.seq_number)
            .filter(|sequence| self.staged_key_sequence != Some(*sequence));
        match previous {
            Some(sequence) if sequence == key_sequence => {
                if self.previous_key_replay_sealed {
                    NewDomainRoom::Sealed
                } else {
                    NewDomainRoom::FreeSlots
                }
            },
            Some(sequence) => NewDomainRoom::ReclaimFrom(sequence),
            None => NewDomainRoom::FreeSlots,
        }
    }

    /// Check an incoming counter WITHOUT committing it (end-device build).
    ///
    /// A known `(source, key_sequence)` domain admits only a strictly greater
    /// counter (R22 §4.3.1.2). Incoming NWK floors are RAM-only, so this
    /// table is their sole authority for the rest of the boot. One slot is
    /// kept for `parent` while it has no floor under `key_sequence`: any
    /// other new domain is admitted only if a slot remains beyond that
    /// reservation. The parent itself takes a free slot or, in a full table,
    /// the earliest-admitted floor of another source (see
    /// [`Self::commit_frame_counter_for_key_with_parent`]). Anything else
    /// that does not fit is refused (fail closed).
    ///
    /// `parent` is the current parent, or the new parent during a secure
    /// rejoin; `None` reserves nothing and replaces nothing.
    #[cfg(not(feature = "router"))]
    #[inline]
    #[must_use = "the counter is only checked"]
    pub fn replay_admission(
        &self,
        source: &IeeeAddress,
        key_sequence: u8,
        counter: u32,
        parent: Option<&IeeeAddress>,
    ) -> ReplayAdmission {
        match self.frame_counter_table.iter().find(|entry| entry.is(*source, key_sequence)) {
            Some(entry) if counter > entry.counter => ReplayAdmission::Fresh,
            Some(_) => ReplayAdmission::Replay,
            None if self.leaf_admits_new_domain(*source, key_sequence, parent) => ReplayAdmission::Fresh,
            None => ReplayAdmission::TableFull,
        }
    }

    /// Whether `replay` still names the same installed NWK key.
    #[inline]
    #[must_use = "the keys are only queried"]
    pub fn replay_counter_key_is_live(&self, replay: &NwkReplayCounter) -> bool {
        self.key_by_seq(replay.key_sequence).is_some_and(|entry| key_fingerprint(&entry.key) == replay.key_fingerprint)
    }

    /// The incoming replay floor of `source` under the network key
    /// `key_sequence`: the highest frame counter verified from it, `None`
    /// before its first verified frame.
    #[inline]
    #[must_use = "the floor is only read"]
    pub fn replay_floor(&self, source: &IeeeAddress, key_sequence: u8) -> Option<u32> {
        self.frame_counter_table.iter().find(|entry| entry.is(*source, key_sequence)).map(|entry| entry.counter)
    }

    /// The incoming replay floors kept for `source`, one per network key
    /// sequence it was heard under.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn replay_floor_count(&self, source: &IeeeAddress) -> usize {
        self.frame_counter_table.iter().filter(|entry| entry.source == *source).count()
    }

    /// Current stale-floor eviction threshold in seconds.
    #[cfg(feature = "router")]
    #[inline]
    #[must_use = "the threshold is only read"]
    pub const fn replay_stale_timeout_secs(&self) -> u16 { self.replay_stale_secs }

    /// Restore the previous inactive network key without making it a future
    /// Switch-Key target.
    #[inline]
    pub fn restore_previous_network_key(&mut self, key: AesKey, seq_number: u8) -> bool {
        let Some(active) = self.primary.as_ref() else {
            return false;
        };
        if active.seq_number == seq_number {
            return active.key == key;
        }
        self.clear_frame_counters_for_key(seq_number);
        self.secondary = Some(NetworkKeyEntry { active: false, key, seq_number });
        self.staged_key_sequence = None;
        self.installed_keys_changed();
        true
    }

    /// Restore a durable replay floor only when the installed key still
    /// matches the key identity that produced it.
    #[inline]
    pub fn restore_replay_counter(&mut self, replay: NwkReplayCounter) -> bool {
        self.replay_counter_key_is_live(&replay)
            && self.commit_frame_counter_for_key(&replay.source, replay.key_sequence, replay.counter)
    }

    /// Retire the previous key retained after a successful Switch-Key.
    ///
    /// A future staged key is never removed by this operation. The caller
    /// must durably record the retirement intent before calling this method,
    /// tombstone the retired key's replay domains, and only then checkpoint
    /// the now-single-key state.
    #[inline]
    pub fn retire_previous_network_key(&mut self) -> Option<NetworkKeyEntry> {
        if self.staged_key_sequence.is_some() {
            return None;
        }
        let retired = self.secondary.take()?;
        self.installed_keys_changed();
        Some(retired)
    }

    /// Return the inactive network-key slot, whether it is a future staged
    /// key or the previous key retained after a switch.
    #[inline]
    #[must_use = "the key is only looked up"]
    pub const fn secondary_key(&self) -> Option<&NetworkKeyEntry> { self.secondary.as_ref() }

    /// Record whether a receive-triggered key activation still has to be
    /// checkpointed.
    pub(crate) const fn set_activation_pending(&mut self, pending: bool) { self.activation_pending = pending; }

    /// Set the active network key.
    #[inline]
    pub fn set_network_key(&mut self, key: AesKey, seq_number: u8) {
        if let Some(active) = self.primary.as_mut()
            && active.seq_number == seq_number
        {
            let key_changed = active.key != key;
            active.key = key;
            active.active = true;
            self.staged_key_sequence = None;
            if key_changed {
                self.clear_frame_counters_for_key(seq_number);
            }
            return;
        }
        if self.secondary.as_ref().is_some_and(|entry| entry.seq_number == seq_number && entry.key == key) {
            self.switch_to_secondary();
            return;
        }

        self.clear_frame_counters_for_key(seq_number);
        let previous = self.primary.take().map(|mut entry| {
            entry.active = false;
            entry
        });
        self.primary = Some(NetworkKeyEntry { active: true, key, seq_number });
        self.secondary = previous.filter(|entry| entry.seq_number != seq_number);
        self.staged_key_sequence = None;
        self.installed_keys_changed();
    }

    /// Set how long a floor must be silent before a router may evict it to
    /// admit a new source. Floors of the parent and children are never
    /// evicted. `u16::MAX` (about 18 h) is the longest supported silence.
    #[cfg(feature = "router")]
    #[inline]
    pub const fn set_replay_stale_timeout_secs(&mut self, secs: u16) { self.replay_stale_secs = secs; }

    /// Install a future network key without activating it.
    ///
    /// Returns `false` for conflicting active-key material or a sequence that
    /// is not newer in the 8-bit serial-number space. An identical delivery
    /// of the retained previous key is an idempotent success, not a new stage.
    #[inline]
    pub fn stage_network_key(&mut self, key: AesKey, seq_number: u8) -> bool {
        let Some(active) = self.primary.as_ref() else {
            self.set_network_key(key, seq_number);
            return true;
        };
        if active.seq_number == seq_number {
            return active.key == key;
        }
        let newer = Self::key_sequence_is_newer(seq_number, active.seq_number);
        if self.secondary.as_ref().is_some_and(|entry| entry.seq_number == seq_number && entry.key == key) {
            if newer {
                self.staged_key_sequence = Some(seq_number);
            }
            return true;
        }
        if !newer {
            return false;
        }

        self.clear_frame_counters_for_key(seq_number);
        self.secondary = Some(NetworkKeyEntry { active: false, key, seq_number });
        self.staged_key_sequence = Some(seq_number);
        self.installed_keys_changed();
        true
    }

    /// Return the key waiting for Switch-Key or authenticated newer-key
    /// traffic.
    #[inline]
    #[must_use = "the key is only looked up"]
    pub fn staged_key(&self) -> Option<&NetworkKeyEntry> {
        let sequence = self.staged_key_sequence?;
        self.key_by_seq(sequence)
    }

    /// Make the secondary key the active one, keeping the previously active
    /// key as the retained previous key.
    const fn switch_to_secondary(&mut self) {
        mem::swap(&mut self.primary, &mut self.secondary);
        self.mark_primary_active();
        self.staged_key_sequence = None;
        // The retained previous key changed: it is open to new replay
        // sources again. The installed key set, and so the floors, did not.
        #[cfg(feature = "router")]
        {
            self.previous_key_replay_sealed = false;
        }
    }
}

impl Default for Context {
    #[inline]
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The IEEE address of test source `index`: every byte `index + 1`.
    fn source(index: usize) -> IeeeAddress {
        let byte: u8 = index.truncate();
        [byte.wrapping_add(1); 8]
    }

    #[test]
    fn nwk_security_builds_the_expected_nonce() {
        let header = NwkSecurityHeader {
            security_control: 0x28,
            frame_counter:    1,
            source_address:   [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08],
            key_seq_number:   0,
        };
        let expected_nonce = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08, 0x01, 0x00, 0x00, 0x00, 0x2D];

        assert_eq!(Context::build_nonce(&header), expected_nonce);
    }

    #[test]
    fn nwk_security_matches_the_shared_ccm_golden_vector() {
        let key = [0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D];
        let header = NwkSecurityHeader {
            security_control: 0x28,
            frame_counter:    1,
            source_address:   [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08],
            key_seq_number:   0,
        };
        let expected = [
            0xAC, 0x17, 0x74, 0xEC, 0x17, 0x76, 0xC2, 0x7C, 0x41, 0xEE, 0x31, 0x0A, 0xE0, 0x0B, 0x5B, 0x5A, 0xA0, 0x05,
            0xC9,
        ];

        let encrypted = assert_some!(Context::new().encrypt(b"NWK-HDR+AUX", b"hello-nwk-frame", &key, &header));
        assert_eq!(encrypted.as_slice(), expected);
    }

    /// A hardware-shaped forward-AES provider (a cipher with a *fallible*,
    /// non-`Infallible` error, like the real TLSR8258 backend) drives
    /// [`Context::encrypt_with`]/[`decrypt_with`] to byte-identical
    /// output as the software wrapper, and a *failing* provider surfaces a
    /// hard `None` (dropped frame) rather than a silent software fall-back.
    #[test]
    fn nwk_security_is_backend_agnostic_and_surfaces_hardware_errors() {
        use zigbee_crypto::{Aes128Forward, ForwardAesProvider, SoftwareAes128};

        struct FlakyCipher {
            fail:  bool,
            inner: SoftwareAes128,
        }
        impl Aes128Forward for FlakyCipher {
            type Error = ();

            fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), ()> {
                if self.fail {
                    return Err(());
                }
                let Ok(()) = self.inner.encrypt_block(block);
                Ok(())
            }
        }
        struct FlakyProvider {
            fail: bool,
        }
        impl ForwardAesProvider for FlakyProvider {
            fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ {
                FlakyCipher { fail: self.fail, inner: SoftwareAes128::new(key) }
            }
        }

        let key = [0x24; 16];
        let header = NwkSecurityHeader {
            security_control: NwkSecurityHeader::ZIGBEE_DEFAULT,
            frame_counter:    7,
            source_address:   [0xAA; 8],
            key_seq_number:   0,
        };
        let security = Context::new();

        // Equivalence: hardware-shaped provider == software wrapper.
        let software = assert_some!(security.encrypt(b"aad", b"secret-payload", &key, &header), "sw encrypt");
        let hardware = assert_some!(
            security.encrypt_with(&mut FlakyProvider { fail: false }, b"aad", b"secret-payload", &key, &header),
            "hw encrypt"
        );
        assert_eq!(software, hardware);
        let round_trip = assert_some!(
            security.decrypt_with(&mut FlakyProvider { fail: false }, b"aad", &hardware, &key, &header),
            "hw decrypt"
        );
        assert_eq!(round_trip.as_slice(), b"secret-payload");

        // A failing backend drops the frame (None), never silently
        // succeeding or falling back to software.
        assert!(
            security
                .encrypt_with(&mut FlakyProvider { fail: true }, b"aad", b"secret-payload", &key, &header)
                .is_none()
        );
        assert!(security.decrypt_with(&mut FlakyProvider { fail: true }, b"aad", &hardware, &key, &header).is_none());
    }

    #[test]
    fn staging_network_key_alone_does_not_activate_it() {
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        assert!(security.stage_network_key([0x22; 16], 2));

        assert_eq!(assert_some!(security.active_key()).seq_number, 1);
        assert_eq!(assert_some!(security.key_by_seq(2)).key, [0x22; 16]);
        assert!(!assert_some!(security.key_by_seq(2)).active);
        assert_eq!(assert_some!(security.staged_key()).seq_number, 2);

        assert!(security.activate_network_key(2));
        assert_eq!(assert_some!(security.active_key()).seq_number, 2);
        assert!(security.staged_key().is_none());
        assert_eq!(assert_some!(security.key_by_seq(1)).key, [0x11; 16]);
        assert!(!assert_some!(security.key_by_seq(1)).active);
        assert!(!security.activate_network_key(3));
    }

    #[test]
    fn receive_activation_requires_staged_marker_and_strict_serial_recency() {
        for (active, candidate, newer) in [
            (3, 4, true),
            (255, 0, true),
            (0, 255, false),
            (4, 3, false),
            (3, 3, false),
            (0, 127, true),
            (0, 128, false),
            (128, 0, false),
        ] {
            let mut security = Context::new();
            security.set_network_key([0x11; 16], active);
            // A retained slot is never an implicit-switch candidate, even if
            // the sequence by itself would compare newer.
            assert!(security.restore_previous_network_key([0x11; 16], candidate));
            assert!(!security.activate_received_key(candidate));
            assert_eq!(security.activate_network_key(candidate), candidate == active);
            assert_eq!(assert_some!(security.active_key()).seq_number, active);

            if candidate != active {
                assert!(security.stage_network_key([0x11; 16], candidate));
            }
            assert_eq!(security.activate_received_key(candidate), newer);
            assert_eq!(assert_some!(security.active_key()).seq_number, if newer { candidate } else { active },);
        }
    }

    #[test]
    fn stale_transport_key_does_not_displace_a_staged_key_or_reset_replay() {
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 255);
        assert!(security.stage_network_key([0x22; 16], 0));
        assert!(security.activate_received_key(0));
        security.commit_frame_counter_for_key(&[0x44; 8], 255, 100);

        assert!(security.stage_network_key([0x11; 16], 255));
        assert!(security.staged_key().is_none());
        assert!(!security.activate_received_key(255));
        assert!(!security.activate_network_key(255));
        assert!(!security.check_frame_counter_for_key(&[0x44; 8], 255, 100));
        assert!(!security.stage_network_key([0x33; 16], 255));

        assert!(security.stage_network_key([0x33; 16], 1));
        assert!(!security.stage_network_key([0x11; 16], 255));
        assert_eq!(assert_some!(security.staged_key()).seq_number, 1);
        assert_eq!(assert_some!(security.active_key()).seq_number, 0);
    }

    #[test]
    fn replay_counters_are_scoped_by_network_key_sequence() {
        let source = [0x44; 8];
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        security.commit_frame_counter_for_key(&source, 1, 100);

        assert!(!security.check_frame_counter_for_key(&source, 1, 1));
        assert!(security.check_frame_counter_for_key(&source, 2, 1));
        security.commit_frame_counter_for_key(&source, 2, 1);
        assert!(!security.check_frame_counter_for_key(&source, 2, 1));
        assert!(!security.check_frame_counter_for_key(&source, 1, 100));
    }

    #[test]
    fn a_full_replay_table_never_forgets_a_floor() {
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(security.commit_frame_counter_for_key(&source(i), 1, 100));
        }

        // A new source is refused (fail closed) instead of evicting anyone.
        let newcomer = [0xF0; 8];
        assert!(!security.check_frame_counter_for_key(&newcomer, 1, 5));
        assert!(!security.commit_frame_counter_for_key(&newcomer, 1, 5));

        // Every recorded floor survives, and known sources still advance.
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(!security.check_frame_counter_for_key(&source(i), 1, 100));
            assert!(security.check_frame_counter_for_key(&source(i), 1, 101));
        }
        assert!(security.commit_frame_counter_for_key(&source(0), 1, 101));
        assert!(!security.check_frame_counter_for_key(&source(0), 1, 101));
    }

    #[test]
    #[cfg(feature = "router")]
    fn reserved_slots_keep_room_for_protected_neighbours() {
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        for i in 0..MAX_FRAME_COUNTER_ENTRIES - 1 {
            assert!(security.commit_frame_counter_for_key(&source(i), 1, 100));
        }
        let stranger = [0xF0; 8];
        // One free slot, still needed by a parent/child without a floor.
        assert_eq!(
            security.check_frame_counter_reserving(&stranger, 1, 5, || 1, |_| false),
            ReplayAdmission::TableFull
        );
        // The protected source itself reserves nothing for itself.
        assert_eq!(security.check_frame_counter_reserving(&stranger, 1, 5, || 0, |_| false), ReplayAdmission::Fresh);
    }

    #[test]
    fn a_replay_and_a_full_table_are_reported_differently() {
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(security.commit_frame_counter_for_key(&source(i), 1, 100));
        }
        #[cfg(feature = "router")]
        let admission = |context: &Context, sender: &IeeeAddress, counter| {
            context.check_frame_counter_reserving(sender, 1, counter, || 0, |_| false)
        };
        #[cfg(not(feature = "router"))]
        let admission =
            |context: &Context, sender: &IeeeAddress, counter| context.replay_admission(sender, 1, counter, None);
        assert_eq!(admission(&security, &source(0), 100), ReplayAdmission::Replay);
        assert_eq!(admission(&security, &source(0), 101), ReplayAdmission::Fresh);
        assert_eq!(admission(&security, &[0xF0; 8], 1), ReplayAdmission::TableFull);
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn an_end_device_keeps_one_replay_slot_for_its_parent() {
        const PARENT: IeeeAddress = [0xEE; 8];
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        for i in 0..MAX_FRAME_COUNTER_ENTRIES - 1 {
            assert!(security.commit_frame_counter_for_key_with_parent(&source(i), 1, 100, Some(&PARENT),));
        }
        // Only the reserved slot is left: another sender is refused as
        // table-full and is not recorded by a commit either.
        let stranger = [0xF0; 8];
        assert_eq!(security.replay_admission(&stranger, 1, 1, Some(&PARENT)), ReplayAdmission::TableFull);
        assert!(!security.commit_frame_counter_for_key_with_parent(&stranger, 1, 1, Some(&PARENT)));
        assert!(!security.has_frame_counter_for_key(&stranger, 1));

        // The parent takes the reserved slot without displacing anyone.
        assert_eq!(security.replay_admission(&PARENT, 1, 1, Some(&PARENT)), ReplayAdmission::Fresh);
        assert!(security.commit_frame_counter_for_key_with_parent(&PARENT, 1, 1, Some(&PARENT)));
        for i in 0..MAX_FRAME_COUNTER_ENTRIES - 1 {
            assert!(security.has_frame_counter_for_key(&source(i), 1));
        }
        // A full table still refuses other senders and still reports a
        // replay of a known one as a replay.
        assert_eq!(security.replay_admission(&stranger, 1, 1, Some(&PARENT)), ReplayAdmission::TableFull);
        assert_eq!(security.replay_admission(&PARENT, 1, 1, Some(&PARENT)), ReplayAdmission::Replay);
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn the_parent_slot_is_not_held_once_the_parent_has_a_floor() {
        const PARENT: IeeeAddress = [0xEE; 8];
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        assert!(security.commit_frame_counter_for_key_with_parent(&PARENT, 1, 5, Some(&PARENT)));
        for i in 0..MAX_FRAME_COUNTER_ENTRIES - 1 {
            assert!(security.commit_frame_counter_for_key_with_parent(&source(i), 1, 100, Some(&PARENT),));
        }
        assert!(security.frame_counter_table.is_full());
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn a_parent_replaces_only_the_oldest_non_parent_floor_of_a_full_table() {
        const PARENT: IeeeAddress = [0xEE; 8];
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        // The parent's key-1 floor was admitted first; then other senders.
        assert!(security.commit_frame_counter_for_key_with_parent(&PARENT, 1, 5, Some(&PARENT)));
        for i in 0..MAX_FRAME_COUNTER_ENTRIES - 1 {
            assert!(security.commit_frame_counter_for_key(&source(i), 1, 100));
        }
        assert!(security.frame_counter_table.is_full());

        // A new domain of the parent (here: under a new key sequence) is
        // admitted and replaces the earliest-admitted *other* floor.
        assert_eq!(security.replay_admission(&PARENT, 2, 1, Some(&PARENT)), ReplayAdmission::Fresh);
        assert!(security.commit_frame_counter_for_key_with_parent(&PARENT, 2, 1, Some(&PARENT)));
        assert!(security.has_frame_counter_for_key(&PARENT, 1));
        assert!(security.has_frame_counter_for_key(&PARENT, 2));
        assert!(!security.has_frame_counter_for_key(&[1; 8], 1));
        for i in 1..MAX_FRAME_COUNTER_ENTRIES - 1 {
            assert!(security.has_frame_counter_for_key(&source(i), 1));
        }
        // The next parent domain takes the next-oldest other floor.
        assert!(security.commit_frame_counter_for_key_with_parent(&PARENT, 3, 1, Some(&PARENT)));
        assert!(!security.has_frame_counter_for_key(&[2; 8], 1));
        assert!(security.has_frame_counter_for_key(&[3; 8], 1));
        assert!(security.has_frame_counter_for_key(&PARENT, 1));

        // Without a known parent nothing is replaced: the conservative forms
        // refuse every new domain of a full table.
        assert!(!security.check_frame_counter_for_key(&PARENT, 4, 1));
        assert!(!security.commit_frame_counter_for_key(&PARENT, 4, 1));
        assert!(security.has_frame_counter_for_key(&[3; 8], 1));
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn a_table_holding_only_parent_floors_refuses_even_the_parent() {
        const PARENT: IeeeAddress = [0xEE; 8];
        let mut security = Context::new();
        let next: u8 = MAX_FRAME_COUNTER_ENTRIES.truncate();
        for sequence in 0..next {
            assert!(security.commit_frame_counter_for_key_with_parent(&PARENT, sequence, 1, Some(&PARENT)));
        }
        assert_eq!(security.replay_admission(&PARENT, next, 1, Some(&PARENT)), ReplayAdmission::TableFull);
        assert!(!security.commit_frame_counter_for_key_with_parent(&PARENT, next, 1, Some(&PARENT)));
    }

    /// Fill the table with key-1 floors for sources `1..=MAX`, then let
    /// `silent` seconds pass for all of them.
    #[cfg(feature = "router")]
    fn full_router_table(silent: u16) -> Context {
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(security.commit_frame_counter_for_key(&source(i), 1, 100));
        }
        security.age_replay_floors(silent);
        security
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_stale_unprotected_floor_is_evicted_for_a_new_source() {
        let mut security = full_router_table(DEFAULT_REPLAY_STALE_SECS);
        // Source 1 keeps talking; every other floor has been silent an hour.
        assert!(security.commit_frame_counter_for_key(&[1; 8], 1, 101));
        let newcomer = [0xF0; 8];
        let unprotected = |_: &IeeeAddress| false;

        assert_eq!(security.check_frame_counter_reserving(&newcomer, 1, 5, || 0, unprotected), ReplayAdmission::Fresh);
        assert!(security.commit_frame_counter_for_key_protecting(&newcomer, 1, 5, unprotected));
        assert!(security.has_frame_counter_for_key(&newcomer, 1));
        assert!(!security.check_frame_counter_for_key(&newcomer, 1, 5));
        // Exactly one stale floor went; the fresh one stayed.
        let survivors =
            (0..MAX_FRAME_COUNTER_ENTRIES).filter(|i| security.has_frame_counter_for_key(&source(*i), 1)).count();
        assert_eq!(survivors, MAX_FRAME_COUNTER_ENTRIES - 1);
        assert!(security.has_frame_counter_for_key(&[1; 8], 1));
        assert!(!security.check_frame_counter_for_key(&[1; 8], 1, 101));
    }

    #[test]
    #[cfg(feature = "router")]
    fn the_longest_silent_floor_is_evicted_first() {
        let mut security = full_router_table(0);
        security.age_replay_floors(DEFAULT_REPLAY_STALE_SECS);
        // Everyone but source 7 speaks once, then another hour passes.
        for i in (0..MAX_FRAME_COUNTER_ENTRIES).filter(|i| *i != 6) {
            assert!(security.commit_frame_counter_for_key(&source(i), 1, 101));
        }
        security.age_replay_floors(DEFAULT_REPLAY_STALE_SECS);
        assert!(security.commit_frame_counter_for_key_protecting(&[0xF0; 8], 1, 5, |_| false));
        assert!(!security.has_frame_counter_for_key(&[7; 8], 1));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_recently_heard_floor_is_never_evicted() {
        let mut security = full_router_table(DEFAULT_REPLAY_STALE_SECS - 1);
        let newcomer = [0xF0; 8];
        assert_eq!(
            security.check_frame_counter_reserving(&newcomer, 1, 5, || 0, |_| false),
            ReplayAdmission::TableFull
        );
        assert!(!security.commit_frame_counter_for_key_protecting(&newcomer, 1, 5, |_| false));
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(!security.check_frame_counter_for_key(&source(i), 1, 100));
        }
        // One more second makes them all stale.
        security.age_replay_floors(1);
        assert!(security.commit_frame_counter_for_key_protecting(&newcomer, 1, 5, |_| false));
    }

    #[test]
    #[cfg(feature = "router")]
    fn parent_and_child_floors_are_never_evicted_even_when_stale() {
        let mut security = full_router_table(u16::MAX);
        let newcomer = [0xF0; 8];
        // Every source is the parent or a child.
        assert_eq!(security.check_frame_counter_reserving(&newcomer, 1, 5, || 0, |_| true), ReplayAdmission::TableFull);
        assert!(!security.commit_frame_counter_for_key_protecting(&newcomer, 1, 5, |_| true));
        // The conservative form never evicts at all.
        assert!(!security.check_frame_counter_for_key(&newcomer, 1, 5));
        assert!(!security.commit_frame_counter_for_key(&newcomer, 1, 5));
        // Only the single unprotected source can give way.
        let protect = |source: &IeeeAddress| *source != [5; 8];
        assert!(security.commit_frame_counter_for_key_protecting(&newcomer, 1, 5, protect));
        assert!(!security.has_frame_counter_for_key(&[5; 8], 1));
        assert!(!security.commit_frame_counter_for_key_protecting(&[0xF1; 8], 1, 5, protect));
        for i in (0..MAX_FRAME_COUNTER_ENTRIES).filter(|i| *i != 4) {
            assert!(security.has_frame_counter_for_key(&source(i), 1));
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn the_stale_timeout_is_configurable() {
        let mut security = full_router_table(0);
        assert_eq!(security.replay_stale_timeout_secs(), DEFAULT_REPLAY_STALE_SECS);
        security.set_replay_stale_timeout_secs(60);
        security.age_replay_floors(59);
        assert!(!security.commit_frame_counter_for_key_protecting(&[0xF0; 8], 1, 5, |_| false));
        security.age_replay_floors(1);
        assert!(security.commit_frame_counter_for_key_protecting(&[0xF0; 8], 1, 5, |_| false));
        // A longer timeout makes the remaining one-minute-old floors fresh.
        security.set_replay_stale_timeout_secs(DEFAULT_REPLAY_STALE_SECS);
        assert!(!security.commit_frame_counter_for_key_protecting(&[0xF1; 8], 1, 5, |_| false));
    }

    #[test]
    #[cfg(feature = "router")]
    fn reserved_slots_also_cap_stale_eviction() {
        let security = full_router_table(DEFAULT_REPLAY_STALE_SECS);
        let stale_but_two = |source: &IeeeAddress| source[0] > 2;
        // Two evictable floors: a stranger may take one while one parent/child
        // still needs room, but not while two still do.
        assert_eq!(
            security.check_frame_counter_reserving(&[0xF0; 8], 1, 5, || 1, stale_but_two),
            ReplayAdmission::Fresh
        );
        assert_eq!(
            security.check_frame_counter_reserving(&[0xF0; 8], 1, 5, || 2, stale_but_two),
            ReplayAdmission::TableFull
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_full_table_reclaims_only_previous_key_floors_and_seals_that_key() {
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(security.commit_frame_counter_for_key(&source(i), 1, 100));
        }
        // Switch to key 2; key 1 stays installed as the previous key.
        security.set_network_key([0x22; 16], 2);
        assert_eq!(security.secondary_key().map(|entry| entry.seq_number), Some(1));

        // A current-key newcomer takes a previous-key floor...
        assert!(security.check_frame_counter_for_key(&source(0), 2, 200));
        assert!(security.commit_frame_counter_for_key(&source(0), 2, 200));
        // ...and the reclaimed previous-key source cannot come back under the
        // previous key at an old counter, nor can any other new source.
        assert!(!security.check_frame_counter_for_key(&source(0), 1, 1));
        assert!(!security.check_frame_counter_for_key(&[0xF0; 8], 1, 1));
        assert!(!security.commit_frame_counter_for_key(&[0xF0; 8], 1, 1));
        // Unreclaimed previous-key floors still hold and still advance.
        for i in 1..MAX_FRAME_COUNTER_ENTRIES {
            assert!(!security.check_frame_counter_for_key(&source(i), 1, 100));
            assert!(security.check_frame_counter_for_key(&source(i), 1, 101));
        }
        // Current-key floors are never reclaimed.
        assert!(!security.check_frame_counter_for_key(&source(0), 2, 200));
    }

    #[test]
    fn active_and_staged_key_floors_are_never_reclaimed() {
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(security.commit_frame_counter_for_key(&source(i), 1, 100));
        }
        assert!(security.stage_network_key([0x22; 16], 2));
        // The staged key's first sender does not displace an active-key floor.
        assert!(!security.check_frame_counter_for_key(&[0xF0; 8], 2, 1));
        assert!(!security.commit_frame_counter_for_key(&[0xF0; 8], 2, 1));
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(!security.check_frame_counter_for_key(&source(i), 1, 100));
        }
    }

    #[test]
    fn replacing_key_material_resets_that_sequences_replay_domain() {
        let source = [0x44; 8];
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        security.commit_frame_counter_for_key(&source, 1, 100);

        security.set_network_key([0x22; 16], 1);

        assert!(security.check_frame_counter_for_key(&source, 1, 0));
    }

    #[test]
    fn clearing_one_sources_replay_state_preserves_other_devices() {
        let source = [0x44; 8];
        let other = [0x55; 8];
        let mut security = Context::new();
        security.set_network_key([0x11; 16], 1);
        security.commit_frame_counter_for_key(&source, 1, 100);
        security.commit_frame_counter_for_key(&source, 2, 200);
        security.commit_frame_counter_for_key(&other, 1, 300);

        security.clear_frame_counters_for_source(&source);

        assert!(security.check_frame_counter_for_key(&source, 1, 0));
        assert!(security.check_frame_counter_for_key(&source, 2, 0));
        assert!(!security.check_frame_counter_for_key(&other, 1, 1));
    }
}

/// A NWK frame another Zigbee stack secured (a device of a Nordic nRF
/// Connect SDK network, as captured in zigbee-rs/zigbee-rs `zigbee-core`
/// security tests, MIT OR Apache-2.0): this stack's header parser, nonce
/// and CCM* must open it, and seal its plaintext into the same bytes.
/// Values only.
#[cfg(test)]
mod foreign_stack_vectors {
    use super::*;
    use crate::frames::NwkHeader;

    /// The network key of the captured network.
    const NETWORK_KEY: AesKey = [0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0, 0, 0, 0, 0, 0, 0, 0];

    /// An End Device Timeout Request of `A4:C1:38:9C:38:30:01:E5` (0xCDE1)
    /// to its parent, the coordinator, under network key 0 (frame counter 1).
    const END_DEVICE_TIMEOUT_REQUEST: [u8; 45] = [
        0x09, 0x1A, // frame control: command, secured, both IEEE addresses
        0x00, 0x00, 0xE1, 0xCD, 0x01, 0x93, // destination, source, radius, sequence
        0xE1, 0x52, 0x38, 0x7D, 0xC1, 0x36, 0xCE, 0xF4, // destination IEEE
        0xE5, 0x01, 0x30, 0x38, 0x9C, 0x38, 0xC1, 0xA4, // source IEEE
        0x28, 0x01, 0x00, 0x00, 0x00, 0xE5, 0x01, 0x30, 0x38, 0x9C, 0x38, 0xC1, 0xA4, 0x00, // auxiliary header
        0xA6, 0xAC, 0x13, // ciphertext
        0xF8, 0x05, 0x7F, 0x53, // MIC
    ];

    /// The frame opened and sealed again: its header, auxiliary header and
    /// plaintext, when the sealed bytes are the frame's.
    fn reseal(frame: &[u8]) -> Option<(NwkHeader, NwkSecurityHeader, heapless::Vec<u8, 128>)> {
        let (header, header_len) = NwkHeader::parse(frame)?;
        let (security, security_len) = NwkSecurityHeader::parse(frame.get(header_len..)?)?;
        let aad_len = header_len.checked_add(security_len)?;
        let mut aad: heapless::Vec<u8, 64> = heapless::Vec::from_slice(frame.get(..aad_len)?).ok()?;
        let control = aad.get_mut(header_len)?;
        *control = (*control & !0x07) | 0x05;
        let ciphertext = frame.get(aad_len..)?;
        let context = Context::new();
        let plaintext = context.decrypt(&aad, ciphertext, &NETWORK_KEY, &security)?;
        let sealed = context.encrypt(&aad, &plaintext, &NETWORK_KEY, &security)?;
        (sealed.as_slice() == ciphertext).then_some((header, security, plaintext))
    }

    #[test]
    fn a_foreign_end_device_timeout_request_opens_under_the_network_key() {
        let (header, security, plaintext) = assert_some!(reseal(&END_DEVICE_TIMEOUT_REQUEST));
        assert_eq!((header.dst_addr.get(), header.src_addr.get()), (0x0000, 0xCDE1));
        assert_eq!(header.src_ieee, Some([0xE5, 0x01, 0x30, 0x38, 0x9C, 0x38, 0xC1, 0xA4]));
        assert_eq!(
            (security.frame_counter, security.source_address, security.key_seq_number),
            (1, [0xE5, 0x01, 0x30, 0x38, 0x9C, 0x38, 0xC1, 0xA4], 0)
        );
        // End Device Timeout Request (0x0B): a timeout enumeration, no
        // configuration bits.
        assert_eq!(plaintext.first(), Some(&0x0B));
        assert_eq!(plaintext.len(), 3);
        assert_eq!(plaintext.get(2), Some(&0x00));

        let mut tampered = END_DEVICE_TIMEOUT_REQUEST;
        if let Some(byte) = tampered.get_mut(38) {
            *byte ^= 0x80;
        }
        assert!(reseal(&tampered).is_none(), "a changed ciphertext fails its MIC");
    }
}
