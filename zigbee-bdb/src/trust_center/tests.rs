//! Tests of the Trust Center table and its admission and link-key policy.

use super::*;
use core::mem::MaybeUninit;
use heapless::Vec;
use zigbee_aps::{
    apsme::{ApsmeRequestKeyIndication, ApsmeUpdateDeviceIndication, ApsmeVerifyKeyIndication},
    security::{derive_ezsp_hashed_link_key, derive_verify_key_hash},
};
use zigbee_crypto::{SoftwareAesProvider, derive_install_code_key, install_code_crc};

const TC: IeeeAddress = [0x10; 8];
const PARENT: IeeeAddress = [0x20; 8];
const DEVICE: IeeeAddress = [0x30; 8];
const PARTNER: IeeeAddress = [0x40; 8];
const INSTALL_CODE: [u8; 18] =
    [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xD4, 0x90];
const INSTALL_CODE_KEY: AesKey =
    [0xFA, 0x80, 0x81, 0xCA, 0xAA, 0x41, 0xD5, 0xAD, 0xE9, 0xB5, 0x65, 0x87, 0x99, 0x26, 0x8B, 0x88];

fn policy() -> TrustCenterPolicy { TrustCenterPolicy::from_attributes(&BdbAttributes::default()) }

fn update(status: ApsUpdateDeviceStatus) -> ApsmeUpdateDeviceIndication {
    ApsmeUpdateDeviceIndication {
        source_address: PARENT,
        device_address: DEVICE,
        device_short_address: ShortAddress::new(0x1234),
        status,
    }
}

#[test]
fn write_into_builds_an_empty_table_in_place() {
    let mut storage = MaybeUninit::<TrustCenterTable>::uninit();
    // Poison: every slot must be written, nothing read first.
    // SAFETY: `storage` is valid for the bytes of one table.
    unsafe { storage.as_mut_ptr().write_bytes(0xA5, 1) }
    // SAFETY: `storage` is valid, aligned storage for one table.
    unsafe { TrustCenterTable::write_into(storage.as_mut_ptr()) }
    // SAFETY: `write_into` initialized every field.
    let table = unsafe { storage.assume_init_mut() };
    assert_eq!(table.devices().count(), 0);
    assert!(table.devices.iter().all(Option::is_none));
    // Every field by name: a new one fails to compile here until
    // `write_into` writes it and this test checks it.
    let TrustCenterTable { devices, pending_link_key_mask, pending_link_keys } = TrustCenterTable::new();
    assert_eq!(table.devices, devices);
    assert_eq!(table.pending_link_keys, pending_link_keys);
    assert_eq!(table.pending_link_key_mask, pending_link_key_mask);
    let address = [0x21; 8];
    assert!(!table.has_pending_link_key_for(&address));
    assert_ok!(table.provision_link_key(address, [0x42; 16], TrustCenterKeyOrigin::ApplicationProvisioned));
    assert_eq!(assert_some!(table.device(&address)).link_key, [0x42; 16]);
}

#[test]
fn default_join_requires_unique_key_exchange_and_verification() {
    let mut table = TrustCenterTable::new();
    let action =
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin)));
    assert!(matches!(action, TrustCenterAction::TransportNetworkKey {
        link_key:                DEFAULT_TC_LINK_KEY,
        require_link_key_update: true,
        parent_address:          _,
        device_address:          _,
        device_short_address:    _,
    }));
    assert_eq!(assert_some!(table.device(&DEVICE)).key_attributes, TrustCenterKeyAttributes::Provisional);

    assert_eq!(
        assert_ok!(table.handle_request_key(
            policy(),
            ApsmeRequestKeyIndication {
                source_address:  DEVICE,
                key_type:        ApsRequestKeyType::TrustCenterLink,
                partner_address: None,
            },
            TC,
        )),
        TrustCenterAction::GenerateTrustCenterLinkKey { device_address: DEVICE }
    );

    let unique = [0xA5; 16];
    assert_ok!(table.install_generated_trust_center_link_key(DEVICE, unique, 15));
    let bad = assert_ok!(table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
        source_address: DEVICE,
        key_type:       0x04,
        hash:           [0_u8; 16],
    }));
    assert_eq!(bad, TrustCenterAction::ConfirmKey { device_address: DEVICE, status: 0xAD });
    assert_eq!(
        table.device(&DEVICE),
        Some(&TrustCenterDevice {
            ieee_address: DEVICE,
            parent_address: PARENT,
            short_address: ShortAddress::new(0x1234),
            link_key: DEFAULT_TC_LINK_KEY,
            key_origin: TrustCenterKeyOrigin::DefaultGlobal,
            key_attributes: TrustCenterKeyAttributes::Provisional,
            join_timeout_remaining_secs: 15,
            active: true,
        })
    );

    let good = assert_ok!(table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
        source_address: DEVICE,
        key_type:       0x04,
        hash:           derive_verify_key_hash(&unique),
    }));
    assert_eq!(good, TrustCenterAction::ConfirmKey { device_address: DEVICE, status: 0x00 });
    assert_eq!(assert_some!(table.device(&DEVICE)).key_attributes, TrustCenterKeyAttributes::Verified);
    assert_eq!(assert_some!(table.device(&DEVICE)).link_key, unique);
    assert_eq!(assert_some!(table.device(&DEVICE)).key_origin, TrustCenterKeyOrigin::GeneratedUnique);
}

#[test]
fn install_code_only_policy_never_falls_back_to_the_global_key() {
    let mut table = TrustCenterTable::new();
    let mut required = policy();
    required.install_codes = TrustCenterInstallCodePolicy::Required;
    required.use_whitelist = false;
    assert_eq!(
        assert_ok!(table.handle_update_device(required, update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))),
        TrustCenterAction::RejectedWithoutCommand { device_address: DEVICE }
    );
    assert!(table.device(&DEVICE).is_none());

    required.allow_rejoins = true;
    assert_eq!(
        assert_ok!(
            table.handle_update_device(required, update(ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin))
        ),
        TrustCenterAction::RejectedWithoutCommand { device_address: DEVICE }
    );
    assert!(table.device(&DEVICE).is_none());
    assert_eq!(
        assert_ok!(table.handle_update_device(required, update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::RemoveDevice {
            parent_address:       PARENT,
            device_address:       DEVICE,
            device_short_address: ShortAddress::new(0x1234),
        }
    );
    assert!(table.device(&DEVICE).is_none());

    let key = assert_ok!(table.provision_install_code(&mut SoftwareAesProvider::new(), DEVICE, &INSTALL_CODE));
    assert_eq!(key, INSTALL_CODE_KEY);
    assert!(matches!(
        assert_ok!(table
            .handle_update_device(
                required,
                update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin)
            )),
        TrustCenterAction::TransportNetworkKey { link_key, parent_address: _, device_address: _, device_short_address: _, require_link_key_update: _ } if link_key == key
    ));
}

/// 48-, 64- and 96-bit install codes (with their CRC) are accepted as
/// well as 128-bit ones (BDB 3.0.1 §10.1); length and CRC are checked.
#[test]
fn shorter_install_codes_are_provisioned() {
    for len in [6, 8, 12] {
        let mut table = TrustCenterTable::new();
        let mut code: Vec<u8, 18> = (0x10_u8..).take(len).collect();
        let crc = install_code_crc(&code);
        assert_ok!(code.extend_from_slice(&crc.to_le_bytes()));
        let key = assert_ok!(table.provision_install_code(&mut SoftwareAesProvider::new(), DEVICE, &code));
        assert_eq!(Ok(key), derive_install_code_key(&code));
        *assert_some!(code.first_mut()) ^= 1;
        assert_eq!(
            table.provision_install_code(&mut SoftwareAesProvider::new(), DEVICE, &code),
            Err(TrustCenterError::InvalidInstallCode(InstallCodeError::InvalidCrc))
        );
    }
    let mut table = TrustCenterTable::new();
    assert_eq!(
        table.provision_install_code(&mut SoftwareAesProvider::new(), DEVICE, &[0_u8; 16]),
        Err(TrustCenterError::InvalidInstallCode(InstallCodeError::InvalidLength))
    );
}

#[test]
fn idle_preprovisioned_install_code_survives_ticks() {
    let mut table = TrustCenterTable::new();
    assert_ok!(table.provision_install_code(&mut SoftwareAesProvider::new(), DEVICE, &INSTALL_CODE));

    assert_eq!(table.tick(policy(), 1), TrustCenterAction::None);
    assert_eq!(table.tick(policy(), u8::MAX), TrustCenterAction::None);
    let device = assert_some!(table.device(&DEVICE));
    assert_eq!(device.link_key, INSTALL_CODE_KEY);
    assert_eq!(device.key_origin, TrustCenterKeyOrigin::InstallCode);
    assert_eq!(device.key_attributes, TrustCenterKeyAttributes::Provisional);
    assert_eq!(device.join_timeout_remaining_secs, 0);
}

#[test]
fn initial_install_code_key_is_not_a_completed_replacement_exchange() {
    let mut table = TrustCenterTable::new();
    assert_ok!(table.provision_install_code(&mut SoftwareAesProvider::new(), DEVICE, &INSTALL_CODE));
    let mut no_replacement = policy();
    no_replacement.require_link_key_update = false;

    assert!(matches!(
        assert_ok!(
            table.handle_update_device(no_replacement, update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))
        ),
        TrustCenterAction::TransportNetworkKey {
            link_key:                INSTALL_CODE_KEY,
            require_link_key_update: false,
            parent_address:          _,
            device_address:          _,
            device_short_address:    _,
        }
    ));
    assert_eq!(
        table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
            source_address: DEVICE,
            key_type:       0x04,
            hash:           derive_verify_key_hash(&INSTALL_CODE_KEY),
        }),
        Err(TrustCenterError::RequestNotPermitted)
    );

    let initial = assert_some!(table.device(&DEVICE));
    assert_eq!(initial.link_key, INSTALL_CODE_KEY);
    assert_eq!(initial.key_origin, TrustCenterKeyOrigin::InstallCode);
    assert_eq!(initial.key_attributes, TrustCenterKeyAttributes::Provisional);

    assert!(matches!(
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))),
        TrustCenterAction::TransportNetworkKey {
            link_key:                INSTALL_CODE_KEY,
            require_link_key_update: true,
            parent_address:          _,
            device_address:          _,
            device_short_address:    _,
        }
    ));

    let replacement = [0xA6; 16];
    assert_ok!(table.install_generated_trust_center_link_key(DEVICE, replacement, 15));
    let pending = assert_some!(table.device(&DEVICE));
    assert_eq!(pending.link_key, INSTALL_CODE_KEY);
    assert_eq!(pending.key_origin, TrustCenterKeyOrigin::InstallCode);
    assert_eq!(pending.key_attributes, TrustCenterKeyAttributes::Provisional);

    assert_eq!(
        assert_ok!(table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
            source_address: DEVICE,
            key_type:       0x04,
            hash:           derive_verify_key_hash(&replacement),
        })),
        TrustCenterAction::ConfirmKey { device_address: DEVICE, status: 0x00 }
    );
    let verified = assert_some!(table.device(&DEVICE));
    assert_eq!(verified.link_key, replacement);
    assert_eq!(verified.key_origin, TrustCenterKeyOrigin::GeneratedUnique);
    assert_eq!(verified.key_attributes, TrustCenterKeyAttributes::Verified);
}

#[test]
fn initial_global_key_is_not_a_completed_replacement_exchange() {
    let mut table = TrustCenterTable::new();
    let mut no_replacement = policy();
    no_replacement.require_link_key_update = false;

    assert!(matches!(
        assert_ok!(
            table.handle_update_device(no_replacement, update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))
        ),
        TrustCenterAction::TransportNetworkKey {
            link_key:                DEFAULT_TC_LINK_KEY,
            require_link_key_update: false,
            parent_address:          _,
            device_address:          _,
            device_short_address:    _,
        }
    ));
    let initial = assert_some!(table.device(&DEVICE));
    assert_eq!(initial.key_origin, TrustCenterKeyOrigin::DefaultGlobal);
    assert_eq!(initial.key_attributes, TrustCenterKeyAttributes::Provisional);
    assert_eq!(
        table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
            source_address: DEVICE,
            key_type:       0x04,
            hash:           derive_verify_key_hash(&DEFAULT_TC_LINK_KEY),
        }),
        Err(TrustCenterError::RequestNotPermitted)
    );
    assert!(matches!(
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))),
        TrustCenterAction::TransportNetworkKey {
            link_key:                DEFAULT_TC_LINK_KEY,
            require_link_key_update: true,
            parent_address:          _,
            device_address:          _,
            device_short_address:    _,
        }
    ));
}

#[test]
fn secured_rejoin_is_removed_without_verified_state_under_the_strict_policy() {
    let mut table = TrustCenterTable::new();
    let mut strict = policy();
    strict.admit_secured_rejoins = false;
    assert_eq!(
        assert_ok!(table.handle_update_device(strict, update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::RemoveDevice {
            parent_address:       PARENT,
            device_address:       DEVICE,
            device_short_address: ShortAddress::new(0x1234),
        }
    );
}

#[test]
fn secured_rejoin_of_an_unknown_device_is_admitted_with_an_unknown_key() {
    // The default policy: the parent decrypted the rejoin with the current
    // network key, so the device is registered where it rejoined.
    let mut table = TrustCenterTable::new();
    assert!(policy().admit_secured_rejoins && !policy().allow_rejoins);
    assert_eq!(
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::None
    );
    let device = *assert_some!(table.device(&DEVICE));
    assert_eq!(device.key_origin, TrustCenterKeyOrigin::Unknown);
    assert_eq!(device.key_attributes, TrustCenterKeyAttributes::Verified);
    assert!(!device.link_key_known());
    assert_eq!((device.parent_address, device.short_address), (PARENT, ShortAddress::new(0x1234)));
    // No key exchange is demanded, so no deadline removes it.
    assert_eq!(device.join_timeout_remaining_secs, 0);
    assert!(device.has_completed_admission());
    assert_eq!(table.tick(policy(), 60), TrustCenterAction::None);
    assert!(table.device(&DEVICE).is_some());
    // Its next secured rejoin is that of an admitted device.
    assert_eq!(
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::None
    );
}

#[test]
fn a_trust_center_rejoin_needing_an_unknown_key_is_refused_without_removal() {
    let mut table = TrustCenterTable::new();
    assert_ok!(table.restore_link_key(
        DEVICE,
        [0; 16],
        TrustCenterKeyOrigin::Unknown,
        TrustCenterKeyAttributes::Verified,
        Some((PARENT, ShortAddress::new(0x1234))),
    ));
    let mut permissive = policy();
    permissive.allow_rejoins = true;
    for policy in [policy(), permissive] {
        assert_eq!(
            assert_ok!(
                table.handle_update_device(policy, update(ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin))
            ),
            TrustCenterAction::RejectedWithoutCommand { device_address: DEVICE }
        );
        // The entry (and with it the parent's child slot) stays.
        assert!(assert_some!(table.device(&DEVICE)).has_completed_admission());
    }
}

#[test]
fn a_restored_ezsp_hashed_device_rejoins_and_verifies_its_derived_key() {
    let mut table = TrustCenterTable::new();
    let root = [0x5A; 16];
    let derived = derive_ezsp_hashed_link_key(&root, &DEVICE);
    // A device the backup lists without a location (not a child).
    assert_ok!(table.restore_link_key(
        DEVICE,
        derived,
        TrustCenterKeyOrigin::EzspHashed,
        TrustCenterKeyAttributes::Verified,
        None
    ));
    assert_eq!(
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::None
    );
    let device = *assert_some!(table.device(&DEVICE));
    // The derived key stays, counts as verified unique: no exchange.
    assert_eq!(device.link_key, derived);
    assert_eq!(device.key_origin, TrustCenterKeyOrigin::EzspHashed);
    assert_eq!(device.join_timeout_remaining_secs, 0);
    // Verify-Key with the derived key succeeds without a replacement.
    let hash = derive_verify_key_hash(&derived);
    assert_eq!(
        assert_ok!(table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
            source_address: DEVICE,
            key_type: 0x04,
            hash,
        })),
        TrustCenterAction::ConfirmKey { device_address: DEVICE, status: 0x00 }
    );
    // A Trust Center rejoin transports the network key under it.
    assert!(matches!(
        assert_ok!(table
            .handle_update_device(
                policy(),
                update(ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin)
            )),
        TrustCenterAction::TransportNetworkKey {
            link_key,
            require_link_key_update: false,
            parent_address: _, device_address: _, device_short_address: _
        } if link_key == derived
    ));
}

#[test]
fn a_factory_new_association_of_an_unknown_or_hashed_device_uses_the_default_key() {
    for origin in [TrustCenterKeyOrigin::Unknown, TrustCenterKeyOrigin::EzspHashed] {
        let mut table = TrustCenterTable::new();
        assert_ok!(table.restore_link_key(
            DEVICE,
            [0x11; 16],
            origin,
            TrustCenterKeyAttributes::Verified,
            Some((PARENT, ShortAddress::new(0x1234))),
        ));
        assert!(matches!(
            assert_ok!(table
                .handle_update_device(
                    policy(),
                    update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin)
                )),
            TrustCenterAction::TransportNetworkKey { link_key, parent_address: _, device_address: _, device_short_address: _, require_link_key_update: _ }
                if link_key == DEFAULT_TC_LINK_KEY
        ));
    }
}

#[test]
fn required_install_codes_still_refuse_an_unknown_secured_rejoin() {
    let mut table = TrustCenterTable::new();
    let mut strict = policy();
    strict.install_codes = TrustCenterInstallCodePolicy::Required;
    assert!(matches!(
        assert_ok!(table.handle_update_device(strict, update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::RemoveDevice { parent_address: _, device_address: _, device_short_address: _ }
    ));
    assert!(table.device(&DEVICE).is_none());
}

#[test]
fn admission_timeout_removes_and_revokes_the_device() {
    let mut table = TrustCenterTable::new();
    let mut policy = policy();
    policy.join_timeout_secs = 2;
    assert_ok!(table.handle_update_device(policy, update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin)));
    assert_eq!(table.tick(policy, 1), TrustCenterAction::None);
    assert!(matches!(table.tick(policy, 1), TrustCenterAction::RemoveDevice {
        device_address:       DEVICE,
        parent_address:       _,
        device_short_address: _,
    }));
    assert!(table.device(&DEVICE).is_none());
}

#[test]
fn pending_replacement_key_uses_the_join_timeout() {
    let mut table = TrustCenterTable::new();
    assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin)));
    assert_ok!(table.install_generated_trust_center_link_key(DEVICE, [0xA7; 16], 2));

    assert_eq!(table.tick(policy(), 1), TrustCenterAction::None);
    assert!(matches!(table.tick(policy(), 1), TrustCenterAction::RemoveDevice {
        device_address:       DEVICE,
        parent_address:       _,
        device_short_address: _,
    }));
    assert!(table.device(&DEVICE).is_none());
}

fn lenient() -> TrustCenterPolicy {
    let mut lenient = policy();
    lenient.require_link_key_update = false;
    lenient
}

/// `bdbTrustCenterRequireKeyExchange` FALSE (the coordinator NCP): a
/// legacy (pre-R21) device that never starts the link-key exchange is
/// admitted on the default global key without a deadline, through a
/// router parent as well.
#[test]
fn a_legacy_join_without_a_required_exchange_has_no_deadline() {
    let mut table = TrustCenterTable::new();
    assert_eq!(
        assert_ok!(table.handle_update_device(lenient(), update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))),
        TrustCenterAction::TransportNetworkKey {
            parent_address:          PARENT,
            device_address:          DEVICE,
            device_short_address:    ShortAddress::new(0x1234),
            link_key:                DEFAULT_TC_LINK_KEY,
            require_link_key_update: false,
        }
    );
    let device = *assert_some!(table.device(&DEVICE));
    assert_eq!(device.join_timeout_remaining_secs, 0);
    assert!(device.has_completed_admission());
    for _ in 0_u8..4 {
        assert_eq!(table.tick(lenient(), u8::MAX), TrustCenterAction::None);
    }
    assert_eq!(table.device(&DEVICE), Some(&device));
    assert_eq!(device.link_key, DEFAULT_TC_LINK_KEY);
    assert_eq!(device.key_origin, TrustCenterKeyOrigin::DefaultGlobal);
    assert_eq!(device.key_attributes, TrustCenterKeyAttributes::Provisional);

    // A Trust Center rejoin (it missed a network-key switch) gets the
    // network key under the global key it holds.
    assert!(matches!(
        assert_ok!(
            table.handle_update_device(lenient(), update(ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin))
        ),
        TrustCenterAction::TransportNetworkKey {
            link_key:                DEFAULT_TC_LINK_KEY,
            require_link_key_update: false,
            parent_address:          _,
            device_address:          _,
            device_short_address:    _,
        }
    ));
    // It may still ask for a unique key later.
    assert_eq!(
        table.handle_request_key(
            lenient(),
            ApsmeRequestKeyIndication {
                source_address:  DEVICE,
                key_type:        ApsRequestKeyType::TrustCenterLink,
                partner_address: None,
            },
            TC,
        ),
        Ok(TrustCenterAction::GenerateTrustCenterLinkKey { device_address: DEVICE })
    );
}

/// A device that starts the exchange and abandons it keeps the key it
/// was admitted with; a later exchange still works.
#[test]
fn an_abandoned_exchange_without_a_required_update_keeps_the_device() {
    let mut table = TrustCenterTable::new();
    assert_ok!(table.handle_update_device(lenient(), update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin)));
    assert_ok!(table.install_generated_trust_center_link_key(DEVICE, [0xA7; 16], 2));
    assert!(!assert_some!(table.device(&DEVICE)).has_completed_admission());
    assert_eq!(table.tick(lenient(), 1), TrustCenterAction::None);
    assert_eq!(table.tick(lenient(), 1), TrustCenterAction::None);
    let device = *assert_some!(table.device(&DEVICE), "still admitted");
    assert!(!table.has_pending_link_key_for(&DEVICE));
    assert_eq!(device.link_key, DEFAULT_TC_LINK_KEY);
    assert_eq!(device.key_origin, TrustCenterKeyOrigin::DefaultGlobal);
    assert_eq!(device.key_attributes, TrustCenterKeyAttributes::Provisional);
    assert!(device.has_completed_admission());
    // The abandoned key verifies nothing.
    assert_eq!(
        table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
            source_address: DEVICE,
            key_type:       0x04,
            hash:           derive_verify_key_hash(&[0xA7; 16]),
        },),
        Err(TrustCenterError::RequestNotPermitted)
    );

    // A new exchange completes as usual.
    let unique = [0xB8; 16];
    assert_ok!(table.install_generated_trust_center_link_key(DEVICE, unique, 15));
    assert_eq!(
        assert_ok!(table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
            source_address: DEVICE,
            key_type:       0x04,
            hash:           derive_verify_key_hash(&unique),
        },)),
        TrustCenterAction::ConfirmKey { device_address: DEVICE, status: 0x00 }
    );
    let renewed = assert_some!(table.device(&DEVICE));
    assert_eq!(renewed.link_key, unique);
    assert_eq!(renewed.key_origin, TrustCenterKeyOrigin::GeneratedUnique);
    assert_eq!(renewed.key_attributes, TrustCenterKeyAttributes::Verified);
}

/// A deadline started under the strict policy (before a firmware update
/// or a host policy change) is not a removal once the policy is lenient.
#[test]
fn a_running_deadline_does_not_remove_once_the_exchange_is_optional() {
    let mut table = TrustCenterTable::new();
    let mut strict = policy();
    strict.join_timeout_secs = 4;
    join_with_default_key(&mut table, strict);
    assert_eq!(table.tick(strict, 2), TrustCenterAction::None);
    assert_eq!(table.tick(lenient(), 2), TrustCenterAction::None);
    let device = assert_some!(table.device(&DEVICE), "kept");
    assert_eq!(device.join_timeout_remaining_secs, 0);
    assert!(device.has_completed_admission());
}

#[test]
fn application_key_request_requires_a_known_non_tc_partner() {
    let mut table = TrustCenterTable::new();
    assert_ok!(table.provision_link_key(DEVICE, [0x51; 16], TrustCenterKeyOrigin::ApplicationProvisioned));
    assert_ok!(table.provision_link_key(PARTNER, [0x52; 16], TrustCenterKeyOrigin::ApplicationProvisioned));
    assert_eq!(
        assert_ok!(table.handle_request_key(
            policy(),
            ApsmeRequestKeyIndication {
                source_address:  DEVICE,
                key_type:        ApsRequestKeyType::ApplicationLink,
                partner_address: Some(PARTNER),
            },
            TC,
        )),
        TrustCenterAction::GenerateApplicationLinkKey { initiator_address: DEVICE, responder_address: PARTNER }
    );
}

/// A device whose key is unknown shares no key with the Trust Center:
/// it can neither obtain a key nor be a partner of an application key,
/// and its Verify-Key proves nothing.
#[test]
fn an_unknown_key_device_gets_no_key_and_verifies_nothing() {
    let mut table = TrustCenterTable::new();
    assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin)));
    assert!(!assert_some!(table.device(&DEVICE)).link_key_known());
    assert_ok!(table.provision_link_key(PARTNER, [0x52; 16], TrustCenterKeyOrigin::ApplicationProvisioned));
    let mut any = policy();
    any.link_key_requests = TrustCenterLinkKeyRequestPolicy::AnyDevice;
    any.application_key_requests = ApplicationLinkKeyRequestPolicy::AnyPair;
    let request = |source, key_type, partner_address| ApsmeRequestKeyIndication {
        source_address: source,
        key_type,
        partner_address,
    };
    for indication in [
        request(DEVICE, ApsRequestKeyType::TrustCenterLink, None),
        request(DEVICE, ApsRequestKeyType::ApplicationLink, Some(PARTNER)),
        request(PARTNER, ApsRequestKeyType::ApplicationLink, Some(DEVICE)),
    ] {
        assert_eq!(
            table.handle_request_key(any, indication, TC),
            Err(TrustCenterError::RequestNotPermitted),
            "{indication:?}"
        );
    }
    // The stored (zero) key and the global key both fail to verify.
    for key in [[0_u8; 16], DEFAULT_TC_LINK_KEY] {
        let hash = derive_verify_key_hash(&key);
        assert_eq!(
            table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
                source_address: DEVICE,
                key_type: 0x04,
                hash,
            },),
            Err(TrustCenterError::RequestNotPermitted)
        );
    }
    assert!(!assert_some!(table.device(&DEVICE)).link_key_known());
}

#[test]
fn allowlist_policy_fails_closed_without_external_authorization() {
    let mut table = TrustCenterTable::new();
    for (address, key) in [(DEVICE, [0x51; 16]), (PARTNER, [0x52; 16])] {
        assert_ok!(table.provision_link_key(address, key, TrustCenterKeyOrigin::ApplicationProvisioned));
    }
    let mut policy = policy();
    policy.application_key_requests = ApplicationLinkKeyRequestPolicy::AllowListOnly;

    assert_eq!(
        table.handle_request_key(
            policy,
            ApsmeRequestKeyIndication {
                source_address:  DEVICE,
                key_type:        ApsRequestKeyType::ApplicationLink,
                partner_address: Some(PARTNER),
            },
            TC,
        ),
        Err(TrustCenterError::RequestNotPermitted)
    );
}

fn join_with_default_key(table: &mut TrustCenterTable, policy: TrustCenterPolicy) {
    assert!(matches!(
        assert_ok!(table.handle_update_device(policy, update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))),
        TrustCenterAction::TransportNetworkKey {
            require_link_key_update: true,
            parent_address:          _,
            device_address:          _,
            device_short_address:    _,
            link_key:                _,
        }
    ));
}

fn verify_replacement(table: &mut TrustCenterTable, key: AesKey) {
    assert_ok!(table.install_generated_trust_center_link_key(DEVICE, key, 15));
    assert_eq!(
        assert_ok!(table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
            source_address: DEVICE,
            key_type:       0x04,
            hash:           derive_verify_key_hash(&key),
        })),
        TrustCenterAction::ConfirmKey { device_address: DEVICE, status: 0x00 }
    );
}

#[test]
fn secured_rejoin_does_not_cut_short_the_initial_key_exchange() {
    let mut table = TrustCenterTable::new();
    let mut policy = policy();
    policy.allow_rejoins = true;
    join_with_default_key(&mut table, policy);
    assert_ok!(table.install_generated_trust_center_link_key(DEVICE, [0xA5; 16], 15));
    assert_eq!(table.tick(policy, 5), TrustCenterAction::None);

    assert_eq!(
        assert_ok!(table.handle_update_device(policy, update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::None
    );
    let device = assert_some!(table.device(&DEVICE));
    assert_eq!(device.join_timeout_remaining_secs, 10);
    // The committed admission key stays separate from the pending one.
    assert_eq!(device.link_key, DEFAULT_TC_LINK_KEY);
    assert!(table.has_pending_link_key_for(&DEVICE));

    // The exchange still has to finish within
    // bdbTrustCenterNodeJoinTimeout.
    assert!(matches!(table.tick(policy, 10), TrustCenterAction::RemoveDevice {
        device_address:       DEVICE,
        parent_address:       _,
        device_short_address: _,
    }));
    assert!(table.device(&DEVICE).is_none());
}

#[test]
fn unknown_secured_rejoin_must_still_complete_the_required_key_update() {
    let mut table = TrustCenterTable::new();
    let mut policy = policy();
    policy.allow_rejoins = true;

    assert_eq!(
        assert_ok!(table.handle_update_device(policy, update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::None
    );
    let device = *assert_some!(table.device(&DEVICE));
    assert_eq!(device.join_timeout_remaining_secs, policy.join_timeout_secs);
    assert!(!device.has_completed_admission());
    assert!(matches!(table.tick(policy, policy.join_timeout_secs), TrustCenterAction::RemoveDevice {
        device_address:       DEVICE,
        parent_address:       _,
        device_short_address: _,
    }));

    // Without a required key update the rejoin is a plain location update.
    let mut relaxed = policy;
    relaxed.require_link_key_update = false;
    assert_ok!(table.handle_update_device(relaxed, update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin)));
    assert_eq!(assert_some!(table.device(&DEVICE)).join_timeout_remaining_secs, 0);
}

#[test]
fn verified_device_secured_rejoin_stays_admitted() {
    let mut table = TrustCenterTable::new();
    join_with_default_key(&mut table, policy());
    verify_replacement(&mut table, [0xA5; 16]);

    assert_eq!(
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::None
    );
    assert_eq!(assert_some!(table.device(&DEVICE)).join_timeout_remaining_secs, 0);
    assert_eq!(table.tick(policy(), u8::MAX), TrustCenterAction::None);
}

#[test]
fn abandoned_voluntary_rekey_keeps_the_verified_device() {
    let mut table = TrustCenterTable::new();
    join_with_default_key(&mut table, policy());
    let verified = [0xA5; 16];
    verify_replacement(&mut table, verified);

    let mut any = policy();
    any.link_key_requests = TrustCenterLinkKeyRequestPolicy::AnyDevice;
    assert!(matches!(
        table.handle_request_key(
            any,
            ApsmeRequestKeyIndication {
                source_address:  DEVICE,
                key_type:        ApsRequestKeyType::TrustCenterLink,
                partner_address: None,
            },
            TC,
        ),
        Ok(TrustCenterAction::GenerateTrustCenterLinkKey { device_address: _ })
    ));
    assert_ok!(table.install_generated_trust_center_link_key(DEVICE, [0xB6; 16], 15));
    assert!(table.has_pending_link_key_for(&DEVICE));

    assert_eq!(table.tick(policy(), 15), TrustCenterAction::None);
    let device = assert_some!(table.device(&DEVICE));
    assert_eq!(device.link_key, verified);
    assert_eq!(device.key_attributes, TrustCenterKeyAttributes::Verified);
    assert_eq!(device.join_timeout_remaining_secs, 0);
    assert!(!table.has_pending_link_key_for(&DEVICE));
}

#[test]
fn join_uses_install_code_key_is_trust_center_admission_policy() {
    let mut attributes = BdbAttributes::default();
    assert_eq!(TrustCenterPolicy::from_attributes(&attributes).install_codes, TrustCenterInstallCodePolicy::Supported);
    attributes.join_uses_install_code_key = true;
    let policy = TrustCenterPolicy::from_attributes(&attributes);
    assert_eq!(policy.install_codes, TrustCenterInstallCodePolicy::Required);

    let mut table = TrustCenterTable::new();
    assert_eq!(
        assert_ok!(table.handle_update_device(policy, update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))),
        TrustCenterAction::RejectedWithoutCommand { device_address: DEVICE }
    );
}

#[test]
fn association_of_a_reset_device_falls_back_to_the_global_key() {
    let mut table = TrustCenterTable::new();
    assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin)));
    let unique = [0x5C; 16];
    assert_ok!(table.install_generated_trust_center_link_key(DEVICE, unique, 15));
    assert_ok!(table.handle_verify_key(&mut SoftwareAesProvider::new(), ApsmeVerifyKeyIndication {
        source_address: DEVICE,
        key_type:       0x04,
        hash:           derive_verify_key_hash(&unique),
    }));
    assert_eq!(assert_some!(table.device(&DEVICE)).link_key, unique);

    // A secured rejoin keeps the verified key.
    assert_eq!(
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::None
    );
    assert_eq!(assert_some!(table.device(&DEVICE)).link_key, unique);

    // A new association (factory-new device) gets the network key under
    // the default global key and must update its link key again.
    assert!(matches!(
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))),
        TrustCenterAction::TransportNetworkKey {
            link_key:                DEFAULT_TC_LINK_KEY,
            require_link_key_update: true,
            parent_address:          _,
            device_address:          _,
            device_short_address:    _,
        }
    ));
    let device = assert_some!(table.device(&DEVICE));
    assert_eq!(device.key_origin, TrustCenterKeyOrigin::DefaultGlobal);
    assert_eq!(device.key_attributes, TrustCenterKeyAttributes::Provisional);
}

#[test]
fn a_restored_generated_key_keeps_its_rules() {
    let mut table = TrustCenterTable::new();
    let unique = [0x6D; 16];
    let parent = [0x11; 8];
    assert_ok!(table.restore_link_key(
        DEVICE,
        unique,
        TrustCenterKeyOrigin::GeneratedUnique,
        TrustCenterKeyAttributes::Verified,
        Some((parent, ShortAddress::new(0x3D7A))),
    ));
    let restored = assert_some!(table.device(&DEVICE));
    assert!(restored.has_verified_replacement_key());
    assert!(restored.has_completed_admission());

    // A secured rejoin is accepted with the restored key.
    let mut strict = policy();
    strict.allow_rejoins = false;
    assert_eq!(
        assert_ok!(table.handle_update_device(strict, update(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))),
        TrustCenterAction::None
    );
    assert_eq!(assert_some!(table.device(&DEVICE)).link_key, unique);

    // A factory-reset device re-associating gets the global key.
    assert!(matches!(
        assert_ok!(table.handle_update_device(policy(), update(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin))),
        TrustCenterAction::TransportNetworkKey {
            link_key:                DEFAULT_TC_LINK_KEY,
            require_link_key_update: true,
            parent_address:          _,
            device_address:          _,
            device_short_address:    _,
        }
    ));
}
