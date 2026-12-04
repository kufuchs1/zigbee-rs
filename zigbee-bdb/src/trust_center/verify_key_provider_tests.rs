//! Verify-Key through the platform AES provider (the MAC's engine).

use super::*;
use zigbee_aps::security::derive_verify_key_hash;
use zigbee_crypto::{Aes128Forward, SoftwareAesProvider};

const DEVICE: IeeeAddress = [0x42; 8];

/// A provider whose engine always fails (a hardware AES fault).
struct FailingAes;
/// The always failing engine of [`FailingAes`].
struct Fails;

impl Aes128Forward for Fails {
    type Error = ();

    fn encrypt_block(&mut self, _block: &mut [u8; 16]) -> Result<(), ()> { Err(()) }
}

impl ForwardAesProvider for FailingAes {
    fn forward_cipher(&mut self, _key: &AesKey) -> impl Aes128Forward + '_ { Fails }
}

fn table_with_pending_key(pending: AesKey) -> TrustCenterTable {
    let mut table = TrustCenterTable::new();
    assert_eq!(
        table.restore_device(TrustCenterDevice {
            active: true,
            ieee_address: DEVICE,
            join_timeout_remaining_secs: 0,
            key_attributes: TrustCenterKeyAttributes::Verified,
            key_origin: TrustCenterKeyOrigin::GeneratedUnique,
            link_key: [0x33; 16],
            parent_address: [0x11; 8],
            short_address: ShortAddress::new(0x1234),
        }),
        Ok(())
    );
    assert_eq!(table.install_generated_trust_center_link_key(DEVICE, pending, 5), Ok(()));
    table
}

fn indication(hash: AesKey) -> ApsmeVerifyKeyIndication {
    ApsmeVerifyKeyIndication { source_address: DEVICE, key_type: 0x04, hash }
}

#[test]
fn the_provider_path_commits_the_verified_key() {
    let pending = [0xA5; 16];
    let hash = derive_verify_key_hash(&pending);
    let mut table = table_with_pending_key(pending);
    let provider = assert_ok!(table.handle_verify_key(&mut SoftwareAesProvider::new(), indication(hash)));
    assert_eq!(provider, TrustCenterAction::ConfirmKey { device_address: DEVICE, status: 0x00 });
    assert_eq!(assert_some!(table.device(&DEVICE)).link_key, pending);
    assert!(!table.has_pending_link_key_for(&DEVICE));
}

#[test]
fn an_aes_failure_rejects_and_commits_nothing() {
    let pending = [0xA5; 16];
    let mut table = table_with_pending_key(pending);
    let action = assert_ok!(table.handle_verify_key(&mut FailingAes, indication(derive_verify_key_hash(&pending))));
    assert_eq!(action, TrustCenterAction::ConfirmKey { device_address: DEVICE, status: 0xAD });
    assert_eq!(assert_some!(table.device(&DEVICE)).link_key, [0x33; 16]);
    assert!(table.has_pending_link_key_for(&DEVICE));
}

#[test]
fn install_code_through_a_provider_derives_the_key_and_fails_closed() {
    // Silicon Labs example code with its CRC (zigbee-crypto vector).
    let code =
        [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xD4, 0x90];
    let mut table = TrustCenterTable::new();
    assert_eq!(
        table.provision_install_code(&mut SoftwareAesProvider::new(), DEVICE, &code),
        Ok([0xFA, 0x80, 0x81, 0xCA, 0xAA, 0x41, 0xD5, 0xAD, 0xE9, 0xB5, 0x65, 0x87, 0x99, 0x26, 0x8B, 0x88,])
    );
    let mut failing = TrustCenterTable::new();
    assert_eq!(failing.provision_install_code(&mut FailingAes, DEVICE, &code), Err(TrustCenterError::CipherFailure));
    assert!(failing.device(&DEVICE).is_none());
}
