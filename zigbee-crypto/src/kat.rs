//! Known-answer vectors for validating a platform AES-128 engine.
//!
//! Enabled with the `kat` feature (and always in this crate's own tests).
//! A hardware backend's host model test wraps its register model in a
//! [`ForwardAesProvider`] and calls [`run_all`]: the engine must reproduce
//!
//! * FIPS-197 / SP 800-38A AES-128 single-block vectors;
//! * IEEE 802.15.4-2006 Annex C.2.1 and C.2.3 CCM* frames (MIC-64 with and
//!   without encryption), checked with a reference CCM* that accepts any MIC
//!   length;
//! * Zigbee CCM* frames (`M = 4`, `L = 2`) through the production
//!   [`ccm_star_encrypt_with`] / [`ccm_star_decrypt_with`] path; and
//! * the Zigbee install-code AES-MMO derivation through
//!   [`derive_install_code_key_with`].
//!
//! Nothing here allocates; the reference CCM* is bounded by
//! [`MAX_REFERENCE_LEN`].

use crate::{
    Aes128Forward,
    AesKey,
    CCM_STAR_NONCE_LEN,
    ForwardAesProvider,
    ccm_star_decrypt_with,
    ccm_star_encrypt_with,
    derive_install_code_key_with,
    xor_into,
};
use core::marker::Destruct;
use heapless::Vec;

/// FIPS-197 Appendix B and C.1, SP 800-38A F.1.1 (first block) and the
/// all-zero key/plaintext block.
pub const AES128_BLOCK_VECTORS: [BlockVector; 4] = [
    BlockVector {
        name:       "FIPS-197 C.1",
        key:        [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F],
        plaintext:  [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        ciphertext: [0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5, 0x5A],
    },
    BlockVector {
        name:       "FIPS-197 B",
        key:        [0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C],
        plaintext:  [0x32, 0x43, 0xF6, 0xA8, 0x88, 0x5A, 0x30, 0x8D, 0x31, 0x31, 0x98, 0xA2, 0xE0, 0x37, 0x07, 0x34],
        ciphertext: [0x39, 0x25, 0x84, 0x1D, 0x02, 0xDC, 0x09, 0xFB, 0xDC, 0x11, 0x85, 0x97, 0x19, 0x6A, 0x0B, 0x32],
    },
    BlockVector {
        name:       "SP 800-38A F.1.1 block 1",
        key:        [0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C],
        plaintext:  [0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96, 0xE9, 0x3D, 0x7E, 0x11, 0x73, 0x93, 0x17, 0x2A],
        ciphertext: [0x3A, 0xD7, 0x7B, 0xB4, 0x0D, 0x7A, 0x36, 0x60, 0xA8, 0x9E, 0xCA, 0xF3, 0x24, 0x66, 0xEF, 0x97],
    },
    BlockVector {
        name:       "zero key, zero block",
        key:        [0; 16],
        plaintext:  [0; 16],
        ciphertext: [0x66, 0xE9, 0x4B, 0xD4, 0xEF, 0x8A, 0x2C, 0x3B, 0x88, 0x4C, 0xFA, 0x59, 0xCA, 0x34, 0x2B, 0x2E],
    },
];

/// The key of the IEEE 802.15.4-2006 Annex C vectors.
const IEEE_KEY: AesKey =
    [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF];

/// IEEE 802.15.4-2006 Annex C.2.1 (beacon, security level 2, MIC-64) and
/// C.2.3 (association request, security level 6, ENC-MIC-64).
pub const IEEE_802_15_4_CCM_STAR_VECTORS: [CcmStarVector; 2] = [
    CcmStarVector {
        name:      "IEEE 802.15.4-2006 C.2.1 beacon MIC-64",
        key:       IEEE_KEY,
        nonce:     [0xAC, 0xDE, 0x48, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x02],
        aad:       &[
            0x08, 0xD0, 0x84, 0x21, 0x43, 0x01, 0x00, 0x00, 0x00, 0x00, 0x48, 0xDE, 0xAC, 0x02, 0x05, 0x00, 0x00, 0x00,
            0x55, 0xCF, 0x00, 0x00, 0x51, 0x52, 0x53, 0x54,
        ],
        plaintext: &[],
        mic_len:   8,
        sealed:    &[0x22, 0x3B, 0xC1, 0xEC, 0x84, 0x1A, 0xB5, 0x53],
    },
    CcmStarVector {
        name:      "IEEE 802.15.4-2006 C.2.3 command ENC-MIC-64",
        key:       IEEE_KEY,
        nonce:     [0xAC, 0xDE, 0x48, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x06],
        aad:       &[
            0x2B, 0xDC, 0x84, 0x21, 0x43, 0x02, 0x00, 0x00, 0x00, 0x00, 0x48, 0xDE, 0xAC, 0xFF, 0xFF, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x48, 0xDE, 0xAC, 0x06, 0x05, 0x00, 0x00, 0x00, 0x01,
        ],
        plaintext: &[0xCE],
        mic_len:   8,
        sealed:    &[0xD8, 0x4F, 0xDE, 0x52, 0x90, 0x61, 0xF9, 0xC6, 0xF1],
    },
];

/// Zigbee CCM* (`M = 4`, `L = 2`) frames: a NWK-shaped golden vector and a
/// captured APS Transport-Key, both cross-checked against the independent
/// `RustCrypto` `ccm` implementation.
pub const ZIGBEE_CCM_STAR_VECTORS: [CcmStarVector; 2] = [
    CcmStarVector {
        name:      "Zigbee NWK golden frame",
        key:       [0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D],
        nonce:     [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08, 0x01, 0x00, 0x00, 0x00, 0x2D],
        aad:       b"NWK-HDR+AUX",
        plaintext: b"hello-nwk-frame",
        mic_len:   4,
        sealed:    &[
            0xAC, 0x17, 0x74, 0xEC, 0x17, 0x76, 0xC2, 0x7C, 0x41, 0xEE, 0x31, 0x0A, 0xE0, 0x0B, 0x5B, 0x5A, 0xA0, 0x05,
            0xC9,
        ],
    },
    CcmStarVector {
        name:      "Zigbee captured APS Transport-Key",
        key:       [0x4B, 0xAB, 0x0F, 0x17, 0x3E, 0x14, 0x34, 0xA2, 0xD5, 0x72, 0xE1, 0xC1, 0xEF, 0x47, 0x87, 0x82],
        nonce:     [0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84, 0x53, 0x50, 0x0B, 0x00, 0x35],
        aad:       &[0x21, 0x95, 0x35, 0x53, 0x50, 0x0B, 0x00, 0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84],
        plaintext: &[
            0x05, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
        ],
        mic_len:   4,
        sealed:    &[
            0xB6, 0x78, 0x43, 0xD6, 0x39, 0xC1, 0x70, 0xF2, 0x0B, 0x53, 0x6F, 0xDA, 0x11, 0xB4, 0x67, 0xCA, 0xAF, 0xEC,
            0xD6, 0xC2, 0x4C, 0xD8, 0x2D, 0xFB, 0xD1, 0xD8, 0x33, 0x8A, 0x1D, 0xBD, 0x15, 0xEE, 0x18, 0x92, 0xAE, 0x51,
            0xAB, 0x41, 0xEB,
        ],
    },
];

/// Silicon Labs install code (with its CRC) and the AES-MMO link key it
/// derives.
pub const INSTALL_CODE_VECTOR: ([u8; 18], AesKey) =
    ([0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xD4, 0x90], [
        0xFA, 0x80, 0x81, 0xCA, 0xAA, 0x41, 0xD5, 0xAD, 0xE9, 0xB5, 0x65, 0x87, 0x99, 0x26, 0x8B, 0x88,
    ]);

/// Longest AAD or payload the reference CCM* accepts.
pub const MAX_REFERENCE_LEN: usize = 128;

/// One AES-128 single-block known answer.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct BlockVector {
    /// The expected ciphertext block.
    pub ciphertext: [u8; 16],
    /// The key.
    pub key:        AesKey,
    /// Where the vector comes from, reported in a [`Failure`].
    pub name:       &'static str,
    /// The plaintext block.
    pub plaintext:  [u8; 16],
}

/// One CCM* frame: `aad` is authenticated, `plaintext` is encrypted, and
/// `sealed` is the encrypted payload followed by a `mic_len`-byte MIC.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CcmStarVector {
    /// The authenticated, unencrypted data.
    pub aad:       &'static [u8],
    /// The key.
    pub key:       AesKey,
    /// The MIC length `M`: 0, 4, 8 or 16.
    pub mic_len:   usize,
    /// Where the vector comes from, reported in a [`Failure`].
    pub name:      &'static str,
    /// The nonce.
    pub nonce:     [u8; CCM_STAR_NONCE_LEN],
    /// The payload before encryption.
    pub plaintext: &'static [u8],
    /// The encrypted payload followed by the MIC.
    pub sealed:    &'static [u8],
}

/// Which known answer an engine failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// The engine reported an error for the named vector.
    Engine(&'static str),
    /// The engine produced a wrong result for the named vector.
    Mismatch(&'static str),
}

/// Run every vector in this module through `provider`.
///
/// # Errors
///
/// The first vector the engine fails, as [`Failure::Engine`] if it reported
/// an error and as [`Failure::Mismatch`] if it computed a wrong result.
#[inline]
pub fn run_all<P>(provider: &mut P) -> Result<(), Failure>
where
    P: ForwardAesProvider,
{
    run_block_vectors(provider)?;
    for vector in &IEEE_802_15_4_CCM_STAR_VECTORS {
        run_reference_ccm_star(provider, vector)?;
    }
    for vector in &ZIGBEE_CCM_STAR_VECTORS {
        run_reference_ccm_star(provider, vector)?;
        run_production_ccm_star(provider, vector)?;
    }
    run_install_code(provider)
}

/// Encrypt every [`AES128_BLOCK_VECTORS`] entry, re-keying for each.
///
/// # Errors
///
/// The first vector the engine fails, as in [`run_all`].
#[inline]
pub fn run_block_vectors<P>(provider: &mut P) -> Result<(), Failure>
where
    P: ForwardAesProvider,
{
    for vector in &AES128_BLOCK_VECTORS {
        let mut block = vector.plaintext;
        engine(provider.forward_cipher(&vector.key).encrypt_block(&mut block), vector.name)?;
        if block != vector.ciphertext {
            return Err(Failure::Mismatch(vector.name));
        }
    }
    Ok(())
}

/// Seal `vector` with the reference CCM* (any MIC length) and compare.
///
/// # Errors
///
/// [`Failure::Engine`] if the engine reports an error, [`Failure::Mismatch`]
/// if the sealed frame differs or the vector is out of the reference's
/// range.
#[inline]
pub fn run_reference_ccm_star<P>(provider: &mut P, vector: &CcmStarVector) -> Result<(), Failure>
where
    P: ForwardAesProvider,
{
    let sealed = reference_ccm_star_seal(&mut provider.forward_cipher(&vector.key), vector)?;
    if sealed.as_slice() != vector.sealed {
        return Err(Failure::Mismatch(vector.name));
    }
    Ok(())
}

/// Seal and open a `M = 4` vector through the production CCM* functions.
///
/// # Errors
///
/// [`Failure::Engine`] if the engine reports an error, [`Failure::Mismatch`]
/// if the sealed or the opened frame differs.
#[inline]
pub fn run_production_ccm_star<P>(provider: &mut P, vector: &CcmStarVector) -> Result<(), Failure>
where
    P: ForwardAesProvider,
{
    let mut cipher = provider.forward_cipher(&vector.key);
    let sealed = engine(ccm_star_encrypt_with(&mut cipher, &vector.nonce, vector.aad, vector.plaintext), vector.name)?
        .ok_or(Failure::Mismatch(vector.name))?;
    if sealed.as_slice() != vector.sealed {
        return Err(Failure::Mismatch(vector.name));
    }
    let opened = engine(ccm_star_decrypt_with(&mut cipher, &vector.nonce, vector.aad, vector.sealed), vector.name)?
        .ok_or(Failure::Mismatch(vector.name))?;
    if opened.as_slice() != vector.plaintext {
        return Err(Failure::Mismatch(vector.name));
    }
    Ok(())
}

/// Derive [`INSTALL_CODE_VECTOR`] with AES-MMO (re-keys every block).
///
/// # Errors
///
/// [`Failure::Engine`] if the derivation fails, [`Failure::Mismatch`] if it
/// derives another key.
#[inline]
pub fn run_install_code<P>(provider: &mut P) -> Result<(), Failure>
where
    P: ForwardAesProvider,
{
    /// The name the failures report.
    const NAME: &str = "Zigbee install-code AES-MMO";
    let (code, expected) = INSTALL_CODE_VECTOR;
    let key = engine(derive_install_code_key_with(provider, &code), NAME)?;
    if key != expected {
        return Err(Failure::Mismatch(NAME));
    }
    Ok(())
}

/// `result`, an error of the engine reported as [`Failure::Engine`] of the
/// vector `name`.
///
/// The engine's own error is opaque to the generic suite, which reports only
/// which vector it failed.
const fn engine<T, E>(result: Result<T, E>, name: &'static str) -> Result<T, Failure>
where
    T: [const] Destruct,
    E: [const] Destruct,
{
    result.or(Err(Failure::Engine(name)))
}

/// Straightforward CCM* (`L = 2`, MIC length 0, 4, 8 or 16) written from
/// IEEE 802.15.4-2006 Annex B, independent of the production `M = 4` code.
fn reference_ccm_star_seal<C>(
    cipher: &mut C,
    vector: &CcmStarVector,
) -> Result<Vec<u8, { MAX_REFERENCE_LEN + 16 }>, Failure>
where
    C: Aes128Forward,
{
    let name = vector.name;
    let mismatch = Failure::Mismatch(name);
    // `M' = (M - 2) / 2` in bits 5..3 of the flags, zero for no MIC.
    let mic_flags = match vector.mic_len {
        0 => 0,
        4 => 0x08,
        8 => 0x18,
        16 => 0x38,
        _ => return Err(mismatch),
    };
    let (Ok(aad_len), Ok(payload_len)) = (u16::try_from(vector.aad.len()), u16::try_from(vector.plaintext.len()))
    else {
        return Err(mismatch);
    };
    let adata_flag = if vector.aad.is_empty() { 0 } else { 0x40 };

    // Authentication: B0 then the length-prefixed AAD, then the payload,
    // each zero-padded to whole blocks (a short last chunk XORs as if padded).
    let mut mac = [0_u8; 16];
    mac[0] = adata_flag | mic_flags | 0x01;
    mac[1..14].copy_from_slice(&vector.nonce);
    mac[14..].copy_from_slice(&payload_len.to_be_bytes());
    engine(cipher.encrypt_block(&mut mac), name)?;

    let mut auth = Vec::<u8, { MAX_REFERENCE_LEN + 2 }>::new();
    if !vector.aad.is_empty() {
        auth.extend_from_slice(&aad_len.to_be_bytes()).or(Err(mismatch))?;
        auth.extend_from_slice(vector.aad).or(Err(mismatch))?;
    }
    for chunk in auth.chunks(16).chain(vector.plaintext.chunks(16)) {
        xor_into(&mut mac, chunk);
        engine(cipher.encrypt_block(&mut mac), name)?;
    }

    // Encryption: counter blocks A_i = 0x01 | nonce | i.
    let counter_block = |index: u16| {
        let mut block = [0_u8; 16];
        block[0] = 0x01;
        block[1..14].copy_from_slice(&vector.nonce);
        block[14..].copy_from_slice(&index.to_be_bytes());
        block
    };
    let mut sealed = Vec::new();
    sealed.extend_from_slice(vector.plaintext).or(Err(mismatch))?;
    for (index, chunk) in (1..=u16::MAX).zip(sealed.chunks_mut(16)) {
        let mut keystream = counter_block(index);
        engine(cipher.encrypt_block(&mut keystream), name)?;
        xor_into(chunk, &keystream);
    }
    let mut s0 = counter_block(0);
    engine(cipher.encrypt_block(&mut s0), name)?;
    xor_into(&mut mac, &s0);
    sealed.extend_from_slice(mac.get(..vector.mic_len).ok_or(mismatch)?).or(Err(mismatch))?;
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SoftwareAesProvider;
    use core::convert::Infallible;

    #[test]
    fn software_aes_passes_every_known_answer() {
        assert_eq!(run_all(&mut SoftwareAesProvider::new()), Ok(()));
    }

    #[test]
    fn reference_ccm_star_matches_production_for_m4() {
        for vector in &ZIGBEE_CCM_STAR_VECTORS {
            assert_eq!(run_reference_ccm_star(&mut SoftwareAesProvider::new(), vector), Ok(()));
        }
    }

    #[test]
    fn a_wrong_engine_is_reported() {
        struct Broken;
        struct BrokenCipher;
        impl Aes128Forward for BrokenCipher {
            type Error = Infallible;

            fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), Self::Error> {
                block[0] ^= 1;
                Ok(())
            }
        }
        impl ForwardAesProvider for Broken {
            fn forward_cipher(&mut self, _key: &AesKey) -> impl Aes128Forward + '_ { BrokenCipher }
        }
        assert_eq!(run_all(&mut Broken), Err(Failure::Mismatch("FIPS-197 C.1")));
    }
}
