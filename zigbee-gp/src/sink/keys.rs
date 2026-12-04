//! GPD key provisioning on the sink (feature `key-provisioning`).
//!
//! Follows `gecko_sdk` `sendCommissioningReply`,
//! `emberAfGreenPowerServerDeriveSharedKeyFromSinkAttribute` and
//! `sli_zigbee_af_gp_key_tc_lk_derivation`:
//!
//! * **Shared key attributes.** gpSharedSecurityKeyType (0x0020) and
//!   gpSharedSecurityKey (0x0021) select the key the sink hands to a GPD that
//!   asks for one (GP Security Key Request in a bidirectional Commissioning
//!   GPDF): the network key (type 1), the NWK-key derived group key (type 3,
//!   HMAC-AES-MMO of the network key over "ZGP", A.1.5.7.1), the GPD group key
//!   itself (type 2) or a derived individual key (type 7, HMAC-AES-MMO of the
//!   group key over the `SrcID` or the GPD IEEE address, A.1.5.7.2 /
//!   A.1.5.12.1). The key goes in the Commissioning Reply and becomes the Sink
//!   Table entry's key; it is protected with gpLinkKey (0x0022, default
//!   `ZigBeeAlliance09`, A.1.5.8.3) when the GPD signalled key encryption in
//!   its Commissioning GPDF.
//! * **Out-of-band keys.** A GPD whose individual key is known out of band (a
//!   label, a QR code) may commission without sending it: the product or host
//!   provisions the key ([`Sink::provision_oob_key`]) before the GPD
//!   commissions. A GPD re-commissioning without a key also keeps its Sink
//!   Table entry's key.
//!
//! Differences from `gecko_sdk`: the network key (type 1) is always sent
//! TC-LK protected, also to a GPD that did not signal key encryption
//! (`gecko_sdk` would send it in clear); gpSharedSecurityKey and gpLinkKey are
//! write-only (a read returns `UNSUPPORTED_ATTRIBUTE` instead of the key to
//! any node holding the network key); gpLinkKey is honoured for key
//! protection in both directions (`gecko_sdk` always uses `ZigBeeAlliance09`);
//! the out-of-band store is an addition (`gecko_sdk` drops a protected
//! GPD that sends no key unidirectionally).

use super::{Sink, zcl_status};
use crate::{
    Error,
    Result,
    cluster::attr,
    codec::Writer,
    security::{self, DEFAULT_TC_LINK_KEY, Direction},
    types::{GpdId, KeyType},
};
use zigbee_crypto::{AesKey, ForwardAesProvider, aes_mmo_hash_with};

/// ZCL bitmap8.
const BITMAP8: u8 = 0x18;
/// Commissioning options bit 7: the extended options field is present.
const EXTENDED_OPTIONS_PRESENT: u8 = 0x80;
/// Extended options bit 6: `GPDkeyEncryption`.
const GPD_KEY_ENCRYPTION: u8 = 0x40;
/// HMAC inner padding byte.
const IPAD: u8 = 0x36;
/// The bits of a key type (3 bits).
const KEY_TYPE_BITS: u8 = 0x07;
/// Out-of-band GPD keys held until the GPD commissions.
pub const MAX_OOB_KEYS: usize = 4;
/// HMAC outer padding byte.
const OPAD: u8 = 0x5C;
/// ZCL "security key 128" data type.
const SECURITY_KEY: u8 = 0xF1;

/// Key material of the sink.
#[derive(Debug, Clone)]
pub(super) struct KeyStore {
    /// `gpLinkKey`.
    link_key:        AesKey,
    /// The network's active key (types 1 and 3), from the runtime.
    network_key:     Option<AesKey>,
    /// Out-of-band keys of GPDs that have not commissioned yet.
    oob:             heapless::Vec<OobKey, MAX_OOB_KEYS>,
    /// `gpSharedSecurityKey`.
    shared_key:      AesKey,
    /// `gpSharedSecurityKeyType`.
    shared_key_type: KeyType,
}

/// The out-of-band key of a GPD.
#[derive(Debug, Clone)]
struct OobKey {
    /// The GPD.
    gpd: GpdId,
    /// Its key.
    key: AesKey,
}

/// The key a sink sends in a Commissioning Reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProvidedKey {
    /// The key.
    pub key:      AesKey,
    /// Its type, the configured shared key type.
    pub key_type: KeyType,
}

impl KeyStore {
    /// No shared key, the default link key, no network key, no
    /// out-of-band key.
    pub(super) const fn new() -> Self {
        Self {
            link_key:        DEFAULT_TC_LINK_KEY,
            network_key:     None,
            oob:             heapless::Vec::new(),
            shared_key:      [0; 16],
            shared_key_type: KeyType::NoKey,
        }
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "GPD key provisioning lives in its own module, behind `key-provisioning`"
)]
impl<const N: usize, const Q: usize> Sink<N, Q> {
    /// Forget the out-of-band key of `gpd`; returns whether one was held.
    #[inline]
    pub fn forget_oob_key(&mut self, gpd: &GpdId) -> bool {
        let before = self.keys.oob.len();
        self.keys.oob.retain(|oob| !oob.gpd.matches(gpd));
        self.keys.oob.len() != before
    }

    /// The link key protecting GPD keys (`gpLinkKey`).
    pub(super) const fn gp_link_key(&self) -> &AesKey { &self.keys.link_key }

    /// The key `gecko_sdk` `sendCommissioningReply` hands to a GPD that
    /// asked for one: the shared key when its type is configured and
    /// differs from the GPD's own key type.
    pub(super) fn key_to_provide<P>(
        &self,
        aes: &mut P,
        gpd: &GpdId,
        gpd_key_type: KeyType,
        requested: bool,
    ) -> Option<ProvidedKey>
    where
        P: ForwardAesProvider,
    {
        let keys = &self.keys;
        if !requested || keys.shared_key_type == KeyType::NoKey || keys.shared_key_type == gpd_key_type {
            return None;
        }
        let key = derive_shared_key(aes, keys.shared_key_type, &keys.shared_key, keys.network_key.as_ref(), gpd)?;
        Some(ProvidedKey { key, key_type: keys.shared_key_type })
    }

    /// Hold the out-of-band key of `gpd` until it commissions (replaces an
    /// earlier one).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a reserved GPD ID, [`Error::BufferFull`]
    /// when [`MAX_OOB_KEYS`] other GPDs wait.
    #[inline]
    pub fn provision_oob_key(&mut self, gpd: GpdId, key: AesKey) -> Result<()> {
        if gpd.is_reserved() {
            return Err(Error::Unsupported);
        }
        if let Some(slot) = self.keys.oob.iter_mut().find(|oob| oob.gpd.matches(&gpd)) {
            slot.key = key;
            return Ok(());
        }
        self.keys.oob.push(OobKey { gpd, key }).or(Err(Error::BufferFull))
    }

    /// Read `gpSharedSecurityKeyType`; the keys are write-only.
    pub(super) const fn read_key_attribute(&self, id: u16, writer: &mut Writer<'_>) -> Result<Option<u8>> {
        match id {
            attr::GP_SHARED_SECURITY_KEY_TYPE => {
                writer.u8(u8::from(self.keys.shared_key_type))?;
                Ok(Some(BITMAP8))
            },
            _ => Ok(None),
        }
    }

    /// The Commissioning Reply's key field: TC-LK protected with
    /// `gpLinkKey` and frame counter `gpd_counter + 1` (A.1.5.8.3) when
    /// `encrypt`.
    pub(super) fn reply_key<P>(
        &self,
        aes: &mut P,
        gpd: &GpdId,
        key: &AesKey,
        encrypt: bool,
        gpd_counter: u32,
    ) -> Option<(AesKey, Option<(u32, u32)>)>
    where
        P: ForwardAesProvider,
    {
        if !encrypt {
            return Some((*key, None));
        }
        let counter = gpd_counter.wrapping_add(1);
        let wrapped = security::wrap_key(aes, &self.keys.link_key, gpd, Direction::ToGpd, counter, key).ok()?;
        Some((wrapped.key, Some((u32::from_le_bytes(wrapped.mic), counter))))
    }

    /// Set `gpLinkKey`, the key that protects GPD keys at commissioning.
    #[inline]
    pub const fn set_gp_link_key(&mut self, key: AesKey) { self.keys.link_key = key; }

    /// The network's active key, for the shared key types 1 and 3 (the
    /// runtime keeps it current).
    #[inline]
    pub const fn set_network_key(&mut self, key: Option<AesKey>) { self.keys.network_key = key; }

    /// Set `gpSharedSecurityKeyType` and `gpSharedSecurityKey` (as a write
    /// of both attributes). [`KeyType::NoKey`] stops key provisioning.
    #[inline]
    pub const fn set_shared_key(&mut self, key_type: KeyType, key: AesKey) {
        self.keys.shared_key_type = key_type;
        self.keys.shared_key = key;
    }

    /// `gpSharedSecurityKeyType`.
    #[inline]
    #[must_use = "the key type is only read"]
    pub const fn shared_key_type(&self) -> KeyType { self.keys.shared_key_type }

    /// A key for a protected GPD that sent none: its out-of-band key (used
    /// once), else its Sink Table entry's key of the same kind.
    pub(super) fn stored_key(&mut self, gpd: &GpdId, key_type: KeyType) -> Option<AesKey> {
        if let Some(index) = self.keys.oob.iter().position(|oob| oob.gpd.matches(gpd)) {
            return Some(self.keys.oob.swap_remove(index).key);
        }
        self.table
            .iter()
            .find(|entry| entry.gpd_id.matches(gpd) && entry.key_type == key_type)
            .and_then(|entry| entry.key)
    }

    /// Write one of the key attributes; `None` for another attribute.
    pub(super) const fn write_key_attribute(&mut self, id: u16, data_type: u8, value: &[u8]) -> Option<u8> {
        match id {
            attr::GP_SHARED_SECURITY_KEY_TYPE => Some(match (data_type, value) {
                (BITMAP8, &[bits]) => match KeyType::from_bits(bits) {
                    Ok(key_type) if bits & !KEY_TYPE_BITS == 0 => {
                        self.keys.shared_key_type = key_type;
                        zcl_status::SUCCESS
                    },
                    Ok(_) | Err(_) => zcl_status::INVALID_VALUE,
                },
                _ => zcl_status::INVALID_DATA_TYPE,
            }),
            attr::GP_SHARED_SECURITY_KEY | attr::GP_LINK_KEY => {
                let (SECURITY_KEY, Ok(key)) = (data_type, AesKey::try_from(value)) else {
                    return Some(zcl_status::INVALID_DATA_TYPE);
                };
                if id == attr::GP_LINK_KEY {
                    self.keys.link_key = key;
                } else {
                    self.keys.shared_key = key;
                }
                Some(zcl_status::SUCCESS)
            },
            _ => None,
        }
    }
}

/// The key of `key_type` `gecko_sdk` derives from the sink attributes for
/// `gpd`; `None` without the needed network key or for "no key".
#[inline]
pub fn derive_shared_key<P>(
    provider: &mut P,
    key_type: KeyType,
    shared_key: &AesKey,
    network_key: Option<&AesKey>,
    gpd: &GpdId,
) -> Option<AesKey>
where
    P: ForwardAesProvider,
{
    match key_type {
        KeyType::NoKey => None,
        KeyType::NwkKey => network_key.copied(),
        KeyType::NwkKeyDerivedGroupKey => hmac_mmo(provider, network_key?, b"ZGP").ok(),
        KeyType::GpdGroupKey | KeyType::IndividualKey => Some(*shared_key),
        KeyType::DerivedIndividualKey => match *gpd {
            GpdId::SrcId(id) => hmac_mmo(provider, shared_key, &id.to_le_bytes()).ok(),
            GpdId::Ieee { ieee, endpoint: _ } => hmac_mmo(provider, shared_key, &ieee).ok(),
        },
    }
}

/// Whether a Commissioning GPDF payload signals GPD key encryption (the
/// extended options' `GPDkeyEncryption` bit, which a GPD also sets when it
/// asks for a key it wants protected).
pub(super) const fn gpd_key_encryption(payload: &[u8]) -> bool {
    match *payload {
        [_, options, extended, ..] if options & EXTENDED_OPTIONS_PRESENT != 0 => extended & GPD_KEY_ENCRYPTION != 0,
        _ => false,
    }
}

/// HMAC-AES-MMO (Zigbee B.1.4) keyed with `key` over `message` (at most 16
/// bytes here).
fn hmac_mmo<P>(provider: &mut P, key: &AesKey, message: &[u8]) -> Result<AesKey>
where
    P: ForwardAesProvider,
{
    let mut inner = [0_u8; 32];
    let mut inner_writer = Writer::new(&mut inner);
    inner_writer.bytes(&key.map(|byte| byte ^ IPAD))?;
    inner_writer.bytes(message.get(..key.len()).unwrap_or(message))?;
    let inner_len = inner_writer.len();
    let inner_hash =
        aes_mmo_hash_with(provider, inner.get(..inner_len).ok_or(Error::BufferFull)?).or(Err(Error::Unsupported))?;
    let mut outer = [0_u8; 32];
    let mut outer_writer = Writer::new(&mut outer);
    outer_writer.bytes(&key.map(|byte| byte ^ OPAD))?;
    outer_writer.bytes(&inner_hash)?;
    aes_mmo_hash_with(provider, &outer).or(Err(Error::Unsupported))
}

#[cfg(test)] mod tests;
