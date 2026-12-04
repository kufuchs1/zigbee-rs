//! Centralized Trust Center admission and link-key policy.

#[cfg(test)]
#[cfg(feature = "ncp-capacity-compact")]
mod ncp_capacity_compact_tests;
#[cfg(test)]
#[cfg(all(feature = "ncp-capacity", not(feature = "ncp-capacity-compact")))]
mod ncp_capacity_tests;
#[cfg(test)] mod tests;
#[cfg(test)] mod verify_key_provider_tests;

use crate::attributes::{
    ApplicationLinkKeyRequestPolicy,
    BdbAttributes,
    TrustCenterInstallCodePolicy,
    TrustCenterLinkKeyRequestPolicy,
};
use core::array;
use zigbee_aps::{
    apsme::{self, ApsRequestKeyType, ApsUpdateDeviceStatus},
    security::{AesKey, DEFAULT_TC_LINK_KEY, derive_verify_key_hash_with},
};
use zigbee_crypto::{ForwardAesProvider, InstallCodeError, derive_install_code_key_with};
use zigbee_types::{IeeeAddress, ShortAddress};

/// Trust Center device table size: 32, or 256 for the coordinator NCP
/// (`ncp-capacity`, ZRHP spec 8.9).
#[cfg(not(feature = "ncp-capacity"))]
pub const MAX_TRUST_CENTER_DEVICES: usize = 32;
#[cfg(feature = "ncp-capacity")]
pub const MAX_TRUST_CENTER_DEVICES: usize = if COMPACT_TABLES { 128 } else { 256 };
/// `ncp-capacity-compact`: 128 Trust Center devices.
#[cfg(feature = "ncp-capacity")]
const COMPACT_TABLES: bool = cfg!(feature = "ncp-capacity-compact");
/// Device slots per word of the pending-replacement mask.
const PENDING_MASK_WORD_BITS: usize = 32;
/// One pending-replacement bit per device slot.
const PENDING_MASK_WORDS: usize = MAX_TRUST_CENTER_DEVICES.div_ceil(PENDING_MASK_WORD_BITS);
/// Short addresses above this one are broadcast or reserved addresses.
const MAX_UNICAST_SHORT_ADDRESS: u16 = 0xFFF7;
/// Confirm-Key status of a verified key (APS `SUCCESS`).
const CONFIRM_KEY_SUCCESS: u8 = 0x00;
/// Confirm-Key status of a key that failed verification (APS
/// `SECURITY_FAIL`).
const CONFIRM_KEY_SECURITY_FAIL: u8 = 0xAD;

/// Where a device's link key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and the PMG24 coordinator (kufuchs1/pmg24_rust) name it; the rename belongs to a \
              follow-up change"
)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime's Trust Center store and the PMG24 coordinator (kufuchs1/pmg24_rust) map every origin to \
              its persisted code without a wildcard arm"
)]
pub enum TrustCenterKeyOrigin {
    /// A key the application provisioned for the device.
    ApplicationProvisioned,
    /// The default global Trust Center link key (`ZigBeeAlliance09`).
    DefaultGlobal,
    /// The unique key an `EmberZNet` Trust Center in hashed link-key mode
    /// gave the device: derived from the restored root key and the EUI-64
    /// (`zigbee_aps::security::derive_ezsp_hashed_link_key`).
    EzspHashed,
    /// A unique key this Trust Center generated and the device verified.
    GeneratedUnique,
    /// A key derived from the device's install code.
    InstallCode,
    /// The device holds a link key this Trust Center does not know: it was
    /// registered from a backup without a key, or admitted by a secured
    /// rejoin (it proved the current network key). It has **no APS
    /// standing**: the runtime gives it a random key that nobody else holds
    /// (never exported or transported), so APS frames to and from it
    /// decrypt under no key at all, the default global key included, and
    /// the Trust Center does not accept unsecured or global-key commands
    /// from it. It is refused as a Request-Key party, a Verify-Key source,
    /// an Update-Device parent and a unicast network-key target, and a
    /// rejoin that needs its key (Trust Center rejoin) is refused without
    /// removing the device. It keeps its network-level membership.
    Unknown,
}

/// Verification state of a device's link key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and the PMG24 coordinator (kufuchs1/pmg24_rust) name it; the rename belongs to a \
              follow-up change"
)]
#[non_exhaustive]
pub enum TrustCenterKeyAttributes {
    /// Admitted with the key, which is not verified yet.
    Provisional = 0x00,
    /// The key is installed but not verified.
    Unverified  = 0x01,
    /// The device proved that it holds the key.
    Verified    = 0x02,
}

impl From<TrustCenterKeyAttributes> for u8 {
    /// The key attribute code of the Trust Center table.
    #[inline]
    fn from(value: TrustCenterKeyAttributes) -> Self {
        match value {
            TrustCenterKeyAttributes::Provisional => 0x00,
            TrustCenterKeyAttributes::Unverified => 0x01,
            TrustCenterKeyAttributes::Verified => 0x02,
        }
    }
}

/// One device in the Trust Center table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::module_name_repetitions, reason = "zigbee-runtime names it; the rename belongs to a follow-up change")]
#[non_exhaustive]
pub struct TrustCenterDevice {
    /// Whether the slot holds an admitted device.
    pub active: bool,
    /// The device's IEEE address.
    pub ieee_address: IeeeAddress,
    /// Seconds left for the device to finish its link-key exchange
    /// (`bdbTrustCenterNodeJoinTimeout`); 0 without a running exchange.
    pub join_timeout_remaining_secs: u8,
    /// Verification state of [`Self::link_key`].
    pub key_attributes: TrustCenterKeyAttributes,
    /// Where [`Self::link_key`] came from.
    pub key_origin: TrustCenterKeyOrigin,
    /// The committed link key of the device.
    pub link_key: AesKey,
    /// IEEE address of the device's parent.
    pub parent_address: IeeeAddress,
    /// The device's short address.
    pub short_address: ShortAddress,
}

impl TrustCenterDevice {
    /// Whether the device finished its admission: no exchange deadline is
    /// running and its location (parent, unicast short address) is known.
    fn has_completed_admission(&self) -> bool {
        self.join_timeout_remaining_secs == 0
            && self.parent_address != [0_u8; 8]
            && self.parent_address != [0xFF_u8; 8]
            && self.short_address.get() <= MAX_UNICAST_SHORT_ADDRESS
    }

    /// A verified unique key: generated by this Trust Center, or derived as
    /// the `EmberZNet` Trust Center of a restored network did.
    const fn has_verified_replacement_key(&self) -> bool {
        matches!(
            (self.key_origin, self.key_attributes),
            (
                TrustCenterKeyOrigin::GeneratedUnique | TrustCenterKeyOrigin::EzspHashed,
                TrustCenterKeyAttributes::Verified
            )
        )
    }

    /// The Trust Center knows the device's link key.
    #[inline]
    #[must_use = "the key's state is only read"]
    pub fn link_key_known(&self) -> bool { self.key_origin != TrustCenterKeyOrigin::Unknown }

    /// A newly provisioned device with `link_key` and no known location.
    #[inline]
    #[must_use = "the device is only built"]
    pub const fn new(ieee_address: IeeeAddress, link_key: AesKey, key_origin: TrustCenterKeyOrigin) -> Self {
        Self {
            active: true,
            ieee_address,
            join_timeout_remaining_secs: 0,
            key_attributes: TrustCenterKeyAttributes::Provisional,
            key_origin,
            link_key,
            parent_address: [0_u8; 8],
            short_address: ShortAddress::new(0xFFFF),
        }
    }

    /// It with `active` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_active(mut self, value: bool) -> Self {
        self.active = value;
        self
    }

    /// It with `join_timeout_remaining_secs` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_join_timeout_remaining_secs(mut self, value: u8) -> Self {
        self.join_timeout_remaining_secs = value;
        self
    }

    /// It with `key_attributes` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_key_attributes(mut self, value: TrustCenterKeyAttributes) -> Self {
        self.key_attributes = value;
        self
    }

    /// It with `parent_address` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_parent_address(mut self, value: IeeeAddress) -> Self {
        self.parent_address = value;
        self
    }

    /// It with `short_address` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_short_address(mut self, value: ShortAddress) -> Self {
        self.short_address = value;
        self
    }
}

/// The Trust Center's admission and link-key policy, taken from the BDB
/// attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(clippy::module_name_repetitions, reason = "zigbee-runtime names it; the rename belongs to a follow-up change")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "BDB v3.0.1 Table 5 defines these as independent boolean attributes, which zigbee-runtime sets one by one"
)]
pub struct TrustCenterPolicy {
    /// Admit a standard secured rejoin of a device this Trust Center has
    /// not admitted (not in its table, or without a known location): the
    /// device proved the current network key, since its parent decrypted the
    /// network-secured Rejoin Request. It is registered with its link key
    /// [`TrustCenterKeyOrigin::Unknown`] (a key already in the table stays):
    /// network-level membership without APS standing, and no key exchange
    /// (it could not complete one). `EmberZNet` admits such rejoins too; it
    /// keeps devices of a restored network that carries no per-device keys
    /// on the network.
    pub admit_secured_rejoins:    bool,
    /// Admit new devices (`bdbTrustCenterAllowJoins`).
    pub allow_joins:              bool,
    /// Admit Trust Center rejoins of devices it has not admitted.
    pub allow_rejoins:            bool,
    /// Policy for application link-key requests.
    pub application_key_requests: ApplicationLinkKeyRequestPolicy,
    /// Install-code admission policy.
    pub install_codes:            TrustCenterInstallCodePolicy,
    /// `bdbTrustCenterNodeJoinTimeout` in seconds.
    pub join_timeout_secs:        u8,
    /// Policy for Trust Center link-key requests.
    pub link_key_requests:        TrustCenterLinkKeyRequestPolicy,
    /// `bdbTrustCenterRequireKeyExchange`.
    pub require_link_key_update:  bool,
    /// Admit only devices already in the table.
    pub use_whitelist:            bool,
}

impl TrustCenterPolicy {
    /// The policy the BDB `attributes` select.
    #[inline]
    #[must_use = "the policy is only built"]
    pub const fn from_attributes(attributes: &BdbAttributes) -> Self {
        Self {
            admit_secured_rejoins:    attributes.trust_center_admit_secured_rejoins,
            allow_joins:              attributes.trust_center_allow_joins,
            allow_rejoins:            attributes.trust_center_allow_rejoins,
            application_key_requests: attributes.trust_center_application_key_request_policy,
            // bdbJoinUsesInstallCodeKey (BDB v3.0.1 Table 5) is Trust Center
            // admission policy: when set, only install-code provisioned
            // nodes may join, regardless of the coarser policy attribute.
            install_codes:            if attributes.join_uses_install_code_key {
                TrustCenterInstallCodePolicy::Required
            } else {
                attributes.trust_center_install_code_policy
            },
            join_timeout_secs:        attributes.trust_center_node_join_timeout,
            link_key_requests:        attributes.trust_center_link_key_request_policy,
            require_link_key_update:  attributes.trust_center_require_key_exchange,
            use_whitelist:            attributes.trust_center_use_whitelist,
        }
    }
}

/// What the runtime has to do after a Trust Center decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::module_name_repetitions, reason = "zigbee-runtime names it; the rename belongs to a follow-up change")]
#[non_exhaustive]
pub enum TrustCenterAction {
    /// Answer a Verify-Key with a Confirm-Key of `status`.
    ConfirmKey {
        /// The device that sent the Verify-Key.
        device_address: IeeeAddress,
        /// The Confirm-Key status.
        status:         u8,
    },
    /// Generate an application link key for a pair of devices.
    GenerateApplicationLinkKey {
        /// The device that requested the key.
        initiator_address: IeeeAddress,
        /// Its partner.
        responder_address: IeeeAddress,
    },
    /// Generate a unique Trust Center link key for a device.
    GenerateTrustCenterLinkKey {
        /// The device that requested the key.
        device_address: IeeeAddress,
    },
    /// Nothing to do.
    None,
    /// Refuse the device without telling it (no command is sent).
    RejectedWithoutCommand {
        /// The refused device.
        device_address: IeeeAddress,
    },
    /// Ask the device's parent to remove it.
    RemoveDevice {
        /// The device to remove.
        device_address:       IeeeAddress,
        /// Its short address.
        device_short_address: ShortAddress,
        /// Its parent.
        parent_address:       IeeeAddress,
    },
    /// Forget a device that left.
    RevokeDevice {
        /// The device that left.
        device_address: IeeeAddress,
    },
    /// Send the network key to an admitted device.
    TransportNetworkKey {
        /// The admitted device.
        device_address:          IeeeAddress,
        /// Its short address.
        device_short_address:    ShortAddress,
        /// The link key to protect the network key with.
        link_key:                AesKey,
        /// Its parent.
        parent_address:          IeeeAddress,
        /// Whether the device must replace its link key.
        require_link_key_update: bool,
    },
}

/// Why the Trust Center refused an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and the PMG24 coordinator (kufuchs1/pmg24_rust) name it; the rename belongs to a \
              follow-up change"
)]
pub enum TrustCenterError {
    /// The platform AES engine failed while hashing or deriving a key. The
    /// operation is rejected; there is no software fall-back.
    CipherFailure,
    /// The device is not in the table.
    DeviceNotFound,
    /// The table has no free slot.
    DeviceTableFull,
    /// The all-zero or all-ones IEEE address, or a non-unicast short address.
    InvalidAddress,
    /// The install code's length or CRC is invalid.
    InvalidInstallCode(InstallCodeError),
    /// The policy does not permit the request.
    RequestNotPermitted,
}

/// The Trust Center's device table with the replacement keys awaiting
/// Verify-Key.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and the PMG24 coordinator (kufuchs1/pmg24_rust) name it; the rename belongs to a \
              follow-up change"
)]
pub struct TrustCenterTable {
    /// Committed admission/current keys. A generated replacement stays out of
    /// this table until Verify-Key proves that the joining device received it.
    devices:               [Option<TrustCenterDevice>; MAX_TRUST_CENTER_DEVICES],
    /// One bit per device slot: whether `pending_link_keys` holds a
    /// replacement for it.
    pending_link_key_mask: [u32; PENDING_MASK_WORDS],
    /// Replacement keys awaiting Verify-Key, indexed with `devices`.
    pending_link_keys:     [AesKey; MAX_TRUST_CENTER_DEVICES],
}

impl TrustCenterTable {
    /// Admit the device of `indication` and hand it the network key under
    /// its link key, requiring a link-key update where the policy or a
    /// pending replacement says so.
    fn admit_with_network_key(
        &mut self,
        policy: TrustCenterPolicy,
        indication: apsme::UpdateDeviceIndication,
    ) -> Result<TrustCenterAction, TrustCenterError> {
        let index = self.ensure_default_device_index(indication.device_address)?;
        let replacement_pending = self.has_pending_link_key(index);
        let device = self.device_at_mut(index)?;
        let require_link_key_update =
            replacement_pending || (policy.require_link_key_update && !device.has_verified_replacement_key());
        let timeout = if require_link_key_update { policy.join_timeout_secs.max(1) } else { 0 };
        update_location(device, indication, timeout);
        Ok(TrustCenterAction::TransportNetworkKey {
            device_address: indication.device_address,
            device_short_address: indication.device_short_address,
            link_key: device.link_key,
            parent_address: indication.source_address,
            require_link_key_update,
        })
    }

    /// Forget every device and every pending replacement key.
    #[inline]
    pub fn clear(&mut self) {
        self.devices.fill(None);
        self.pending_link_keys.fill([0_u8; 16]);
        self.pending_link_key_mask = [0; PENDING_MASK_WORDS];
    }

    /// Drop the pending replacement key of slot `index`.
    fn clear_pending_link_key(&mut self, index: usize) {
        clear_pending(&mut self.pending_link_keys, &mut self.pending_link_key_mask, index);
    }

    /// The admitted device with IEEE address `address`.
    #[inline]
    #[must_use = "the device is only read"]
    pub fn device(&self, address: &IeeeAddress) -> Option<&TrustCenterDevice> {
        self.devices().find(|device| device.ieee_address == *address)
    }

    /// The device in slot `index`.
    fn device_at_mut(&mut self, index: usize) -> Result<&mut TrustCenterDevice, TrustCenterError> {
        self.devices.get_mut(index).and_then(Option::as_mut).ok_or(TrustCenterError::DeviceNotFound)
    }

    /// The slot of the admitted device with IEEE address `address`.
    fn device_index(&self, address: IeeeAddress) -> Option<usize> {
        self.devices.iter().position(|slot| slot.is_some_and(|device| device.active && device.ieee_address == address))
    }

    /// The admitted device with IEEE address `address`, for changes.
    #[inline]
    pub fn device_mut(&mut self, address: &IeeeAddress) -> Option<&mut TrustCenterDevice> {
        self.devices.iter_mut().flatten().find(|device| device.active && device.ieee_address == *address)
    }

    /// The admitted devices.
    #[inline]
    pub fn devices(&self) -> impl Iterator<Item = &TrustCenterDevice> {
        self.devices.iter().flatten().filter(|device| device.active)
    }

    /// The slot of `address`, provisioned with the default global key if the
    /// device is not in the table yet.
    fn ensure_default_device_index(&mut self, address: IeeeAddress) -> Result<usize, TrustCenterError> {
        if self.device_index(address).is_none() {
            self.provision_link_key(address, DEFAULT_TC_LINK_KEY, TrustCenterKeyOrigin::DefaultGlobal)?;
        }
        self.device_index(address).ok_or(TrustCenterError::DeviceTableFull)
    }

    /// A free slot: never used, or of a device that is no longer admitted.
    fn free_slot(&self) -> Result<usize, TrustCenterError> {
        self.devices
            .iter()
            .position(|slot| slot.is_none_or(|device| !device.active))
            .ok_or(TrustCenterError::DeviceTableFull)
    }

    /// Decide on an APS Request-Key of a device.
    ///
    /// # Errors
    ///
    /// [`TrustCenterError::DeviceNotFound`] for a requester that is not
    /// admitted, [`TrustCenterError::InvalidAddress`] for an application key
    /// request without a partner, and [`TrustCenterError::RequestNotPermitted`]
    /// where the policy or an unknown key forbids the request.
    #[inline]
    pub fn handle_request_key(
        &self,
        policy: TrustCenterPolicy,
        indication: apsme::RequestKeyIndication,
        trust_center_address: IeeeAddress,
    ) -> Result<TrustCenterAction, TrustCenterError> {
        let device = self.device(&indication.source_address).ok_or(TrustCenterError::DeviceNotFound)?;
        // A device whose key is unknown shares no key with this Trust
        // Center: nothing could reach it (or its partner) securely.
        if !device.link_key_known() {
            return Err(TrustCenterError::RequestNotPermitted);
        }
        match indication.key_type {
            ApsRequestKeyType::TrustCenterLink => {
                let allowed = match policy.link_key_requests {
                    TrustCenterLinkKeyRequestPolicy::Never => false,
                    TrustCenterLinkKeyRequestPolicy::AnyDevice => true,
                    TrustCenterLinkKeyRequestPolicy::ProvisionalOnly => {
                        device.key_attributes == TrustCenterKeyAttributes::Provisional
                    },
                };
                if !allowed {
                    return Err(TrustCenterError::RequestNotPermitted);
                }
                Ok(TrustCenterAction::GenerateTrustCenterLinkKey { device_address: indication.source_address })
            },
            ApsRequestKeyType::ApplicationLink => {
                let responder = indication.partner_address.ok_or(TrustCenterError::InvalidAddress)?;
                let policy_allows = match policy.application_key_requests {
                    ApplicationLinkKeyRequestPolicy::Never | ApplicationLinkKeyRequestPolicy::AllowListOnly => false,
                    ApplicationLinkKeyRequestPolicy::AnyPair => true,
                };
                if responder == trust_center_address
                    || self.device(&responder).is_none_or(|partner| !partner.link_key_known())
                    || !policy_allows
                {
                    return Err(TrustCenterError::RequestNotPermitted);
                }
                Ok(TrustCenterAction::GenerateApplicationLinkKey {
                    initiator_address: indication.source_address,
                    responder_address: responder,
                })
            },
            // A key type of a later APS revision is not one this Trust Center
            // hands out.
            _unknown => Err(TrustCenterError::RequestNotPermitted),
        }
    }

    /// Decide on an APS Update-Device: a join, a rejoin or a device that
    /// left.
    ///
    /// # Errors
    ///
    /// [`TrustCenterError::InvalidAddress`] for an invalid device or parent
    /// address, [`TrustCenterError::DeviceTableFull`] when a device to admit
    /// finds no free slot.
    #[inline]
    pub fn handle_update_device(
        &mut self,
        policy: TrustCenterPolicy,
        indication: apsme::UpdateDeviceIndication,
    ) -> Result<TrustCenterAction, TrustCenterError> {
        validate_device_address(indication.device_address)?;
        validate_device_address(indication.source_address)?;
        match indication.status {
            ApsUpdateDeviceStatus::DeviceLeft => {
                Ok(TrustCenterAction::RevokeDevice { device_address: indication.device_address })
            },
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin => self.secured_rejoin(policy, indication),
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin => {
                if !policy.allow_joins
                    || (policy.use_whitelist && self.device(&indication.device_address).is_none())
                    || !self.install_code_policy_allows_admission(policy, indication.device_address)
                {
                    return Ok(TrustCenterAction::RejectedWithoutCommand { device_address: indication.device_address });
                }
                // A MAC association comes from a factory-new device: the
                // unique key this Trust Center generated for an earlier
                // membership is gone on its side, so the network key would
                // be undecryptable. Fall back to the default global key
                // (and require a new link-key update). Install-code and
                // provisioned keys are preconfigured on the device and stay;
                // with install codes required nothing is relaxed.
                if policy.install_codes != TrustCenterInstallCodePolicy::Required
                    && self.device(&indication.device_address).is_some_and(|device| {
                        matches!(
                            device.key_origin,
                            TrustCenterKeyOrigin::GeneratedUnique
                                | TrustCenterKeyOrigin::EzspHashed
                                | TrustCenterKeyOrigin::Unknown
                        )
                    })
                {
                    self.provision_link_key(
                        indication.device_address,
                        DEFAULT_TC_LINK_KEY,
                        TrustCenterKeyOrigin::DefaultGlobal,
                    )?;
                }
                self.admit_with_network_key(policy, indication)
            },
            ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin => {
                let known_admitted =
                    self.device(&indication.device_address).is_some_and(TrustCenterDevice::has_completed_admission);
                // The network key would go out under a key this Trust Center
                // does not know: refuse without removing the device, which
                // keeps its entry (and its parent its child slot) for a
                // secured rejoin with the current network key.
                if self.device(&indication.device_address).is_some_and(|device| !device.link_key_known()) {
                    return Ok(TrustCenterAction::RejectedWithoutCommand { device_address: indication.device_address });
                }
                if !self.install_code_policy_allows_admission(policy, indication.device_address)
                    || (!known_admitted && !policy.allow_rejoins)
                {
                    return Ok(TrustCenterAction::RejectedWithoutCommand { device_address: indication.device_address });
                }
                self.admit_with_network_key(policy, indication)
            },
            // A status of a later APS revision admits nothing.
            _unknown => Ok(TrustCenterAction::RejectedWithoutCommand { device_address: indication.device_address }),
        }
    }

    /// Check a Verify-Key hash with the platform AES provider `aes`
    /// (normally the MAC) and commit a pending replacement key on success.
    ///
    /// # Errors
    ///
    /// [`TrustCenterError::DeviceNotFound`] for a device that is not
    /// admitted, [`TrustCenterError::RequestNotPermitted`] for one that has
    /// neither a pending replacement nor a verified unique key.
    #[inline]
    pub fn handle_verify_key<P>(
        &mut self,
        aes: &mut P,
        indication: apsme::VerifyKeyIndication,
    ) -> Result<TrustCenterAction, TrustCenterError>
    where
        P: ForwardAesProvider,
    {
        let index = self.device_index(indication.source_address).ok_or(TrustCenterError::DeviceNotFound)?;
        let (key, commits_replacement) = if let Some(pending) = self.pending_link_key(index) {
            (pending, true)
        } else {
            let device = self.device_at_mut(index)?;
            if !device.has_verified_replacement_key() {
                return Err(TrustCenterError::RequestNotPermitted);
            }
            (device.link_key, false)
        };
        // An AES engine failure answers the device with a failed
        // confirmation and commits nothing (never a software fall-back).
        let success = derive_verify_key_hash_with(aes, &key)
            .is_some_and(|expected| constant_time_eq(&expected, &indication.hash));
        if success && commits_replacement {
            let device = self.device_at_mut(index)?;
            device.link_key = key;
            device.key_origin = TrustCenterKeyOrigin::GeneratedUnique;
            device.key_attributes = TrustCenterKeyAttributes::Verified;
            device.join_timeout_remaining_secs = 0;
            self.clear_pending_link_key(index);
        }
        Ok(TrustCenterAction::ConfirmKey {
            device_address: indication.source_address,
            status:         if success { CONFIRM_KEY_SUCCESS } else { CONFIRM_KEY_SECURITY_FAIL },
        })
    }

    /// Whether slot `index` has a replacement key awaiting Verify-Key.
    fn has_pending_link_key(&self, index: usize) -> bool { pending_bit(&self.pending_link_key_mask, index) }

    /// Whether a generated replacement link key for `address` is still
    /// awaiting Verify-Key. Runtimes that mirror pending keys into the APS key
    /// table can use this after [`Self::tick`] to discard an abandoned one.
    #[inline]
    #[must_use = "the key's state is only read"]
    pub fn has_pending_link_key_for(&self, address: &IeeeAddress) -> bool {
        self.device_index(*address).is_some_and(|index| self.has_pending_link_key(index))
    }

    /// Whether the install-code policy lets `address` be admitted: install
    /// codes are not required, or it holds an install-code or a verified
    /// unique key.
    fn install_code_policy_allows_admission(&self, policy: TrustCenterPolicy, address: IeeeAddress) -> bool {
        policy.install_codes != TrustCenterInstallCodePolicy::Required
            || self.device(&address).is_some_and(|device| {
                device.key_origin == TrustCenterKeyOrigin::InstallCode || device.has_verified_replacement_key()
            })
    }

    /// Hold the generated replacement key `key` of `address` until the
    /// device verifies it, and start its `join_timeout_secs` deadline.
    ///
    /// # Errors
    ///
    /// [`TrustCenterError::DeviceNotFound`] for a device that is not
    /// admitted.
    #[inline]
    pub fn install_generated_trust_center_link_key(
        &mut self,
        address: IeeeAddress,
        key: AesKey,
        join_timeout_secs: u8,
    ) -> Result<(), TrustCenterError> {
        let index = self.device_index(address).ok_or(TrustCenterError::DeviceNotFound)?;
        self.set_pending_link_key(index, key);
        let device = self.device_at_mut(index)?;
        device.join_timeout_remaining_secs = join_timeout_secs.max(1);
        Ok(())
    }

    /// An empty table.
    #[inline]
    #[must_use = "the table is only built"]
    pub fn new() -> Self {
        Self {
            devices:               array::from_fn(|_| None),
            pending_link_key_mask: [0; PENDING_MASK_WORDS],
            pending_link_keys:     [[0_u8; 16]; MAX_TRUST_CENTER_DEVICES],
        }
    }

    /// The replacement key slot `index` holds, if any.
    fn pending_link_key(&self, index: usize) -> Option<AesKey> {
        self.pending_link_keys.get(index).copied().filter(|_| self.has_pending_link_key(index))
    }

    /// Derive the install-code link key with the platform AES provider
    /// `aes` (normally the MAC) and provision it for `address`.
    ///
    /// # Errors
    ///
    /// [`TrustCenterError::InvalidInstallCode`] for a code with an invalid
    /// length or CRC, [`TrustCenterError::CipherFailure`] when the AES engine
    /// fails, and the errors of [`Self::provision_link_key`].
    #[inline]
    pub fn provision_install_code<P>(
        &mut self,
        aes: &mut P,
        address: IeeeAddress,
        install_code: &[u8],
    ) -> Result<AesKey, TrustCenterError>
    where
        P: ForwardAesProvider,
    {
        // 48-, 64-, 96- or 128-bit codes with their CRC-16 (BDB 3.0.1
        // §10.1, R22 4.6.3.4): `derive_install_code_key_with` checks the
        // length (8/10/14/18 bytes) and the CRC.
        let key = derive_install_code_key_with(aes, install_code).map_err(|error| {
            if error == InstallCodeError::CipherFailure {
                TrustCenterError::CipherFailure
            } else {
                TrustCenterError::InvalidInstallCode(error)
            }
        })?;
        self.provision_link_key(address, key, TrustCenterKeyOrigin::InstallCode)?;
        Ok(key)
    }

    /// Provision `key` of `origin` for `address` as a provisional key, in
    /// its slot or a free one, and drop any pending replacement.
    ///
    /// # Errors
    ///
    /// [`TrustCenterError::InvalidAddress`] for the all-zero or all-ones
    /// address, [`TrustCenterError::DeviceTableFull`] without a free slot.
    #[inline]
    pub fn provision_link_key(
        &mut self,
        address: IeeeAddress,
        key: AesKey,
        origin: TrustCenterKeyOrigin,
    ) -> Result<(), TrustCenterError> {
        validate_device_address(address)?;
        if let Some(index) = self.device_index(address) {
            let device = self.device_at_mut(index)?;
            device.link_key = key;
            device.key_origin = origin;
            device.key_attributes = TrustCenterKeyAttributes::Provisional;
            device.join_timeout_remaining_secs = 0;
            self.clear_pending_link_key(index);
            return Ok(());
        }
        let index = self.free_slot()?;
        self.put(index, TrustCenterDevice::new(address, key, origin))
    }

    /// Store `device` in slot `index` without a pending replacement.
    fn put(&mut self, index: usize, device: TrustCenterDevice) -> Result<(), TrustCenterError> {
        *self.devices.get_mut(index).ok_or(TrustCenterError::DeviceTableFull)? = Some(device);
        self.clear_pending_link_key(index);
        Ok(())
    }

    /// Restore `device` from persistent storage, in its slot or a free one.
    ///
    /// # Errors
    ///
    /// [`TrustCenterError::InvalidAddress`] for the all-zero or all-ones
    /// address, [`TrustCenterError::DeviceTableFull`] without a free slot.
    #[inline]
    pub fn restore_device(&mut self, device: TrustCenterDevice) -> Result<(), TrustCenterError> {
        validate_device_address(device.ieee_address)?;
        let index = match self.device_index(device.ieee_address) {
            Some(index) => index,
            None => self.free_slot()?,
        };
        self.put(index, device)
    }

    /// Install a link key restored from a backup with its origin and
    /// verification state, and the device's last known location (parent
    /// IEEE, short address) when the backup carries it. Unlike
    /// [`Self::provision_link_key`] the key keeps what it was: a verified
    /// unique key stays a verified generated key, so the join and rejoin
    /// rules treat the device as before the backup.
    ///
    /// # Errors
    ///
    /// [`TrustCenterError::InvalidAddress`] for an invalid device or parent
    /// address or a non-unicast short address, and the errors of
    /// [`Self::provision_link_key`].
    #[inline]
    pub fn restore_link_key(
        &mut self,
        address: IeeeAddress,
        key: AesKey,
        origin: TrustCenterKeyOrigin,
        attributes: TrustCenterKeyAttributes,
        location: Option<(IeeeAddress, ShortAddress)>,
    ) -> Result<(), TrustCenterError> {
        if let Some((parent, short)) = location {
            validate_device_address(parent)?;
            if short.get() > MAX_UNICAST_SHORT_ADDRESS {
                return Err(TrustCenterError::InvalidAddress);
            }
        }
        self.provision_link_key(address, key, origin)?;
        let index = self.device_index(address).ok_or(TrustCenterError::DeviceNotFound)?;
        let device = self.device_at_mut(index)?;
        device.key_attributes = attributes;
        if let Some((parent, short)) = location {
            device.parent_address = parent;
            device.short_address = short;
        }
        Ok(())
    }

    /// Forget the device `address` and its pending replacement key. `false`
    /// if it was not admitted.
    #[inline]
    pub fn revoke(&mut self, address: &IeeeAddress) -> bool {
        let Some(index) = self.device_index(*address) else {
            return false;
        };
        let Ok(device) = self.device_at_mut(index) else {
            return false;
        };
        device.active = false;
        device.join_timeout_remaining_secs = 0;
        self.clear_pending_link_key(index);
        true
    }

    /// Decide on a standard secured rejoin: the device proved the current
    /// network key, so it changes only its location, unless the policy
    /// refuses it.
    fn secured_rejoin(
        &mut self,
        policy: TrustCenterPolicy,
        indication: apsme::UpdateDeviceIndication,
    ) -> Result<TrustCenterAction, TrustCenterError> {
        let admission_key_allowed = self.install_code_policy_allows_admission(policy, indication.device_address);
        let previously_admitted =
            self.device(&indication.device_address).is_some_and(TrustCenterDevice::has_completed_admission);
        if !admission_key_allowed || !(previously_admitted || policy.allow_rejoins || policy.admit_secured_rejoins) {
            return Ok(TrustCenterAction::RemoveDevice {
                device_address:       indication.device_address,
                device_short_address: indication.device_short_address,
                parent_address:       indication.source_address,
            });
        }
        if !previously_admitted && !policy.allow_rejoins {
            // `admit_secured_rejoins`: the network key is the proof;
            // the link key stays what the table holds, or unknown.
            if self.device_index(indication.device_address).is_none() {
                self.provision_link_key(indication.device_address, [0_u8; 16], TrustCenterKeyOrigin::Unknown)?;
            }
            let index = self.device_index(indication.device_address).ok_or(TrustCenterError::DeviceTableFull)?;
            let device = self.device_at_mut(index)?;
            if device.key_origin == TrustCenterKeyOrigin::Unknown {
                device.key_attributes = TrustCenterKeyAttributes::Verified;
            }
            // An exchange still running keeps its deadline; a known
            // key that is not a verified unique one must still be
            // replaced, as for any admission.
            let timeout = if device.join_timeout_remaining_secs != 0 {
                device.join_timeout_remaining_secs
            } else if device.link_key_known()
                && policy.require_link_key_update
                && !device.has_verified_replacement_key()
            {
                policy.join_timeout_secs.max(1)
            } else {
                0
            };
            update_location(device, indication, timeout);
            return Ok(TrustCenterAction::None);
        }
        let index = self.ensure_default_device_index(indication.device_address)?;
        let device = self.device_at_mut(index)?;
        // A secured rejoin only changes the device's location. It must
        // neither cut short an initial key exchange that is still
        // running (bdbTrustCenterNodeJoinTimeout) nor admit a device
        // the Trust Center does not know — e.g. one recreated under
        // `allow_rejoins` with the default global key — without the
        // required link-key update.
        let timeout = if device.join_timeout_remaining_secs != 0 {
            device.join_timeout_remaining_secs
        } else if !previously_admitted && policy.require_link_key_update && !device.has_verified_replacement_key() {
            policy.join_timeout_secs.max(1)
        } else {
            0
        };
        update_location(device, indication, timeout);
        Ok(TrustCenterAction::None)
    }

    /// Hold `key` as the replacement key of slot `index`.
    fn set_pending_link_key(&mut self, index: usize, key: AesKey) {
        let (word, bit) = pending_mask_position(index);
        if let (Some(pending), Some(mask)) =
            (self.pending_link_keys.get_mut(index), self.pending_link_key_mask.get_mut(word))
        {
            *pending = key;
            *mask |= bit;
        }
    }

    /// Advance the key-exchange deadlines by `elapsed_secs`.
    ///
    /// `bdbTrustCenterNodeJoinTimeout` bounds both an initial admission that
    /// still has to start its link-key update and a generated replacement
    /// key that is still waiting for Verify-Key. What expiry means depends
    /// on `bdbTrustCenterRequireKeyExchange`
    /// ([`TrustCenterPolicy::require_link_key_update`]):
    ///
    /// * required: a device that has not finished the exchange (and holds no
    ///   verified unique key) is removed ([`TrustCenterAction::RemoveDevice`]);
    /// * not required: only the unfinished replacement is abandoned. The device
    ///   stays admitted on the key it was admitted with (the default global key
    ///   of a legacy, pre-R21 device that never requests one, an install-code
    ///   or provisioned key), exactly as a verified device that abandons a
    ///   voluntary re-key keeps its verified key.
    #[inline]
    pub fn tick(&mut self, policy: TrustCenterPolicy, elapsed_secs: u8) -> TrustCenterAction {
        if elapsed_secs == 0 {
            return TrustCenterAction::None;
        }
        for (index, slot) in self.devices.iter_mut().enumerate() {
            let Some(device) = slot.as_mut().filter(|device| device.active) else {
                continue;
            };
            let initial_exchange_pending = device.join_timeout_remaining_secs != 0
                && device.key_attributes == TrustCenterKeyAttributes::Provisional;
            let replacement_pending = pending_bit(&self.pending_link_key_mask, index);
            if !initial_exchange_pending && !replacement_pending {
                continue;
            }
            device.join_timeout_remaining_secs = device.join_timeout_remaining_secs.saturating_sub(elapsed_secs);
            if device.join_timeout_remaining_secs == 0 {
                if device.has_verified_replacement_key() || !policy.require_link_key_update {
                    // A voluntary re-key of an already verified device that
                    // did not finish only abandons the replacement: the
                    // committed, verified key and the admission stay valid.
                    // Without a required exchange the same holds for the
                    // admission key of any device.
                    clear_pending(&mut self.pending_link_keys, &mut self.pending_link_key_mask, index);
                    continue;
                }
                let action = TrustCenterAction::RemoveDevice {
                    device_address:       device.ieee_address,
                    device_short_address: device.short_address,
                    parent_address:       device.parent_address,
                };
                device.active = false;
                clear_pending(&mut self.pending_link_keys, &mut self.pending_link_key_mask, index);
                return action;
            }
        }
        TrustCenterAction::None
    }

    /// [`Self::new`] directly into caller-provided storage, slot by slot:
    /// no whole-table temporary (about 17 KiB with `ncp-capacity`) on the
    /// stack.
    ///
    /// # Safety
    /// `slot` must point to valid, properly aligned, uninitialized storage for
    /// `Self`.
    #[inline]
    pub unsafe fn write_into(slot: *mut Self) {
        // Every field is written below; the test
        // `write_into_builds_an_empty_table_in_place` names every field, so a
        // new one fails it until it is written here too.
        // SAFETY: the caller guarantees that `slot` is valid and aligned, so
        // is the place of its `devices` field.
        let devices = unsafe { &raw mut (*slot).devices }.cast::<Option<TrustCenterDevice>>();
        for index in 0..MAX_TRUST_CENTER_DEVICES {
            // SAFETY: `index` is inside the `devices` array.
            let device = unsafe { devices.add(index) };
            // SAFETY: `device` is a valid, aligned element of `devices`.
            unsafe { device.write(None) }
        }
        // SAFETY: as for `devices`.
        let pending_link_keys = unsafe { &raw mut (*slot).pending_link_keys };
        // SAFETY: `pending_link_keys` is valid and aligned, and all-zero byte
        // arrays are valid values.
        unsafe { pending_link_keys.write_bytes(0, 1) }
        // SAFETY: as for `devices`.
        let pending_link_key_mask = unsafe { &raw mut (*slot).pending_link_key_mask };
        // SAFETY: `pending_link_key_mask` is valid and aligned, and all-zero
        // words are valid values.
        unsafe { pending_link_key_mask.write_bytes(0, 1) }
    }
}

impl Default for TrustCenterTable {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// Drop the replacement key of slot `index` from `pending_link_keys` and
/// `mask`.
fn clear_pending(
    pending_link_keys: &mut [AesKey; MAX_TRUST_CENTER_DEVICES],
    mask: &mut [u32; PENDING_MASK_WORDS],
    index: usize,
) {
    if let Some(pending) = pending_link_keys.get_mut(index) {
        *pending = [0_u8; 16];
    }
    let (word, bit) = pending_mask_position(index);
    if let Some(bits) = mask.get_mut(word) {
        *bits &= !bit;
    }
}

/// Compare two keys in time independent of where they differ.
fn constant_time_eq(left: &[u8; 16], right: &[u8; 16]) -> bool {
    left.iter().zip(right).fold(0_u8, |difference, (left_byte, right_byte)| difference | (left_byte ^ right_byte)) == 0
}

/// Whether `mask` marks slot `index` as holding a replacement key.
fn pending_bit(mask: &[u32], index: usize) -> bool {
    let (word, bit) = pending_mask_position(index);
    mask.get(word).is_some_and(|bits| bits & bit != 0)
}

/// The mask word and bit of slot `index`.
const fn pending_mask_position(index: usize) -> (usize, u32) {
    (index.div_euclid(PENDING_MASK_WORD_BITS), 1_u32 << index.rem_euclid(PENDING_MASK_WORD_BITS))
}

/// Record the device's new location from `indication` and its exchange
/// deadline `timeout`.
const fn update_location(device: &mut TrustCenterDevice, indication: apsme::UpdateDeviceIndication, timeout: u8) {
    device.parent_address = indication.source_address;
    device.short_address = indication.device_short_address;
    device.join_timeout_remaining_secs = timeout;
    device.active = true;
}

/// Refuse the all-zero and the all-ones IEEE address.
fn validate_device_address(address: IeeeAddress) -> Result<(), TrustCenterError> {
    if address == [0_u8; 8] || address == [0xFF_u8; 8] { Err(TrustCenterError::InvalidAddress) } else { Ok(()) }
}
