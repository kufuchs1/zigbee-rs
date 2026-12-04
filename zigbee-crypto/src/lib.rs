//! Low-stack cryptographic primitives shared by the Zigbee protocol layers.
//!
//! AES-128-CCM* as Zigbee profiles it (`M = 4`, `L = 2`), the AES-MMO hash
//! and the install-code link key derivation, the key fingerprint and the
//! zeroisation of secrets, and an AES-128 `CTR_DRBG` ([`ctr_drbg`]). Every
//! operation takes its block cipher from an [`Aes128Forward`] or a
//! [`ForwardAesProvider`], so a platform AES engine can serve it; the software
//! core is the default.

#![no_std]
// Const trait implementations of the standard library, so that the counter
// block of CCM*, the install-code CRC and the key fingerprint are const
// functions with `From` and slice ranges like the rest of the code; the CRC
// vectors and the fingerprint are checked when the crate is built.
#![feature(const_convert, const_index, const_trait_impl)]
// The known-answer suite replaces an engine's error, of the engine's own
// type, in a const function: `Result::or` drops the error and the unused
// alternative (`const_destruct`).
#![cfg_attr(any(test, feature = "kat"), feature(const_destruct, const_result_trait_fn))]

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;
pub mod ctr_drbg;
#[cfg(any(test, feature = "kat"))] pub mod kat;

use aes::{
    Aes128,
    cipher::{BlockCipherEncrypt as _, KeyInit as _},
};
use core::{
    convert::Infallible,
    ptr,
    sync::atomic::{self, Ordering},
};
use heapless::Vec;

/// Capacity of an encrypted Zigbee payload including its MIC.
pub const CCM_STAR_BUFFER_CAPACITY: usize = CCM_STAR_MAX_PLAINTEXT_LEN + CCM_STAR_MIC_LEN;
/// Largest AAD length supported by CCM's two-byte length encoding.
pub const CCM_STAR_MAX_AAD_LEN: usize = 0xFEFF;
/// Maximum plaintext length supported by the fixed Zigbee frame buffer.
pub const CCM_STAR_MAX_PLAINTEXT_LEN: usize = 124;
/// MIC length for Zigbee ENC-MIC-32 security.
pub const CCM_STAR_MIC_LEN: usize = 4;
/// AES-CCM* nonce length used by Zigbee.
pub const CCM_STAR_NONCE_LEN: usize = 13;

/// Flags of the counter blocks `A_i`: `L - 1 = 1`.
const CCM_AI_FLAGS: u8 = 0x01;
/// Flags of `B_0` with AAD: `Adata`, `(M - 2) / 2 = 1` and `L - 1 = 1`.
const CCM_B0_FLAGS_ADATA: u8 = 0x49;
/// Flags of `B_0` without AAD: `(M - 2) / 2 = 1` and `L - 1 = 1`.
const CCM_B0_FLAGS_NO_ADATA: u8 = 0x09;

/// A 128-bit AES key.
pub type AesKey = [u8; 16];

/// A single-block AES-128 forward (encrypt) permutation.
///
/// It is abstracted so that CCM* can run on a software implementation or on
/// a hardware accelerator.
///
/// # Why only forward/encrypt
///
/// AES-CCM* (RFC 3610-style, as profiled by Zigbee, `M=4`, `L=2`) uses AES
/// only in CBC-MAC mode (for the authentication tag) and CTR mode (for the
/// keystream) — both of which call the block cipher's *forward*
/// permutation exclusively, even when the overall operation is
/// "decrypt/verify" (`ccm_star_decrypt` still only calls `aes_enc`, never
/// an inverse round). So a `Aes128Forward` implementation never needs to
/// provide a decrypt primitive for CCM* to work, which is exactly what
/// keeps this trait minimal and keeps a hardware backend from having to
/// implement (or even possess, if the silicon lacked it) an inverse-cipher
/// path.
///
/// # Integration model
///
/// This trait exists so [`ccm_star_encrypt_with`]/[`ccm_star_decrypt_with`]
/// can be generic over the cipher implementation while
/// [`ccm_star_encrypt`]/[`ccm_star_decrypt`] (the crate's existing public
/// API, unchanged) keep defaulting to [`SoftwareAes128`]. Embedded NWK/APS
/// paths obtain their keyed cipher through [`ForwardAesProvider`], allowing a
/// platform-owned accelerator to serve CCM* and AES-MMO without changing the
/// software-only public wrappers.
pub trait Aes128Forward {
    /// Error type surfaced by [`Self::encrypt_block`]. Software
    /// implementations should use [`Infallible`]; hardware implementations
    /// should use their own bounded timeout/hardware error enum (never panic
    /// and never spin unboundedly).
    type Error;

    /// Encrypt `block` in place, in AES-128 ECB single-block forward mode.
    ///
    /// # Errors
    ///
    /// The implementation's own error when the engine fails; `block` is then
    /// unspecified.
    fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), Self::Error>;
}

/// A source of keyed forward AES-128 permutations.
///
/// # Why a *factory*, not a single keyed cipher
///
/// Both users of AES in the Zigbee stack want a *fresh* keyed permutation
/// under a caller-chosen key:
///
/// * CCM* (`ccm_star_*`) keys the block cipher once per frame, then reuses that
///   keyed permutation across every CBC-MAC / CTR block of the frame.
/// * AES-MMO hashing (`zigbee-aps`'s key derivation) re-keys the block cipher
///   **every block** — the running hash becomes the next block's key.
///
/// A single keyed [`Aes128Forward`] value cannot express the MMO case, so
/// the abstraction that both share is "give me a keyed cipher for *this*
/// key", i.e. this trait. [`forward_cipher`](Self::forward_cipher) is
/// called once per frame by CCM* and once per block by MMO — the returned
/// cipher's own [`Aes128Forward::encrypt_block`] (the true hot path) stays
/// statically dispatched and inlinable, so only the (comparatively rare)
/// re-key crosses the provider boundary.
///
/// # Software default, hardware override
///
/// The provided default returns [`SoftwareAes128`] on every platform, so a
/// backend that says nothing keeps the exact software behaviour this crate
/// has always had. A platform with an AES accelerator (docs/PORTING.md)
/// overrides
/// [`forward_cipher`](Self::forward_cipher) to hand back a hardware-backed
/// [`Aes128Forward`]; because the override returns a *different* concrete
/// type, nothing in that platform's image references [`SoftwareAes128`] and
/// the `RustCrypto` software core is dead-code-eliminated. No hardware error
/// is ever silently swallowed: the returned cipher's
/// [`Aes128Forward::Error`] flows out of `ccm_star_*_with` to the caller,
/// which must surface it (never fall back to software).
pub trait ForwardAesProvider {
    /// Produce a forward AES-128 permutation keyed with `key`.
    #[inline]
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ { SoftwareAes128::new(key) }
}

/// The always-available software [`Aes128Forward`].
///
/// It is the `RustCrypto` `aes` crate's constant-time-by-design software
/// AES-128, used by [`ccm_star_encrypt`]/[`ccm_star_decrypt`] on every
/// platform, unless a caller explicitly opts into a hardware backend via
/// [`ccm_star_encrypt_with`]/[`ccm_star_decrypt_with`].
pub struct SoftwareAes128(Aes128);

/// Zero-sized [`ForwardAesProvider`] that always uses the software AES core.
///
/// This is the provider the crate's own software wrappers
/// ([`ccm_star_encrypt`]/[`ccm_star_decrypt`] and the `zigbee-nwk` /
/// `zigbee-aps` `*` non-`_with` entry points) pass, and the one host tests
/// use to exercise the generic provider path without needing a platform
/// MAC. It carries no state, so constructing one per operation costs
/// nothing and preserves the "one key expansion per frame" behaviour CCM*
/// has always had.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct SoftwareAesProvider;

/// Failure while hashing data with Zigbee's AES-MMO construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AesMmoError {
    /// The selected AES backend failed.
    CipherFailure,
    /// The input length cannot be represented by the 16-bit bit-length field.
    InputTooLong,
}

/// Failure while validating or deriving a Zigbee install-code link key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InstallCodeError {
    /// The selected AES backend failed while computing the AES-MMO hash.
    CipherFailure,
    /// The appended little-endian CRC-16/X-25 does not match the code bytes.
    InvalidCrc,
    /// The full code must contain 6, 8, 12, or 16 data bytes plus a 2-byte CRC.
    InvalidLength,
}

impl SoftwareAes128 {
    /// Expand `key` into round keys ready for [`Aes128Forward::encrypt_block`].
    #[inline]
    #[must_use = "the cipher is only built"]
    pub fn new(key: &AesKey) -> Self { Self(Aes128::new(key.into())) }
}

impl Aes128Forward for SoftwareAes128 {
    /// Software AES never fails.
    type Error = Infallible;

    #[inline]
    fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), Self::Error> {
        self.0.encrypt_block(block.into());
        Ok(())
    }
}

impl SoftwareAesProvider {
    /// Construct the (stateless) software provider.
    #[inline]
    #[must_use = "the provider is only built"]
    pub const fn new() -> Self { Self }
}

impl ForwardAesProvider for SoftwareAesProvider {
    #[inline]
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ { SoftwareAes128::new(key) }
}

/// Stable non-secret identity for binding persisted counter state to a key.
///
/// This is not used as authentication material. A collision can only retain a
/// stale high replay floor (fail closed); it cannot make a forged frame pass
/// CCM authentication.
#[inline]
#[must_use = "the fingerprint is only computed"]
pub const fn key_fingerprint(key: &AesKey) -> u32 {
    let mut hash = 0x811C_9DC5_u32;
    let mut rest = key.as_slice();
    while let Some((&byte, tail)) = rest.split_first() {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
        rest = tail;
    }
    hash
}

// The fingerprint is 32-bit FNV-1a over the key's 16 octets, checked when the
// crate is built: the all-zero key, the octets 0..15 and the default Trust
// Center link key (`ZigBeeAlliance09`).
const _: () = assert!(
    key_fingerprint(&[0; 16]) == 0x6969_1905
        && key_fingerprint(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) == 0xC8FF_F215
        && key_fingerprint(b"ZigBeeAlliance09") == 0xB4F3_DA11,
    "the key fingerprint is not 32-bit FNV-1a"
);

/// Overwrite secret material with zeros in a way the optimiser cannot elide.
///
/// Uses volatile byte stores followed by a compiler fence, so the wipe is not
/// removed as a dead store even when the buffer is dropped or reused right
/// after. `no_std`, allocation-free and dependency-free.
#[inline(never)]
pub fn zeroize(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference.
        unsafe { ptr::write_volatile(byte, 0) }
    }
    atomic::compiler_fence(Ordering::SeqCst);
}

/// [`zeroize`] for a single AES key.
#[inline]
pub fn zeroize_key(key: &mut AesKey) { zeroize(key); }

/// Zigbee AES-MMO hash (Core R22 Annex B.1.3) using software AES.
///
/// # Errors
///
/// [`AesMmoError::InputTooLong`] if the bit length of `data` does not fit in
/// 16 bits.
#[inline]
pub fn aes_mmo_hash(data: &[u8]) -> Result<AesKey, AesMmoError> {
    aes_mmo_hash_with(&mut SoftwareAesProvider::new(), data)
}

/// Zigbee AES-MMO hash using a platform-provided forward AES implementation.
///
/// The message is padded with `0x80`, zeroes, and a 16-bit big-endian bit
/// length as defined by the Zigbee security specification.
///
/// # Errors
///
/// [`AesMmoError::InputTooLong`] if the bit length of `data` does not fit in
/// 16 bits, [`AesMmoError::CipherFailure`] if the provider's cipher fails.
#[inline]
pub fn aes_mmo_hash_with<P>(provider: &mut P, data: &[u8]) -> Result<AesKey, AesMmoError>
where
    P: ForwardAesProvider,
{
    let bit_len = data.len().checked_mul(8).and_then(|len| u16::try_from(len).ok()).ok_or(AesMmoError::InputTooLong)?;
    let mut hash = [0_u8; 16];
    let (blocks, remainder) = data.as_chunks::<16>();

    for block in blocks {
        aes_mmo_compress(provider, &mut hash, block)?;
    }

    // The rest of the data and the `0x80` end mark: at most 15 bytes and one.
    let mut final_block = [0_u8; 16];
    copy_prefix(&mut final_block, remainder.iter().chain(&[0x80]));
    if remainder.len() > 13 {
        aes_mmo_compress(provider, &mut hash, &final_block)?;
        final_block = [0_u8; 16];
    }
    final_block[14..].copy_from_slice(&bit_len.to_be_bytes());
    aes_mmo_compress(provider, &mut hash, &final_block)?;
    Ok(hash)
}

/// Calculate the CRC appended to a Zigbee installation code.
///
/// Zigbee uses CRC-16/X-25 (`poly=0x1021`, reflected form `0x8408`,
/// `init=0xFFFF`, `xorout=0xFFFF`) and stores the result little-endian.
#[inline]
#[must_use = "the CRC is only computed"]
pub const fn install_code_crc(data: &[u8]) -> u16 {
    let mut crc = 0xFFFF_u16;
    let mut rest = data;
    while let Some((&byte, tail)) = rest.split_first() {
        crc ^= u16::from(byte);
        let mut bit = 0_u8;
        while bit < 8 {
            crc = if crc & 1 == 0 { crc >> 1_u32 } else { (crc >> 1_u32) ^ 0x8408 };
            bit = bit.strict_add(1);
        }
        rest = tail;
    }
    !crc
}

// The CRCs of the Silicon Labs install-code examples, checked when the crate
// is built; the CRC of no data is `init ^ xorout`.
const _: () = assert!(
    install_code_crc(&[0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5, 0x05])
        == 0xB5C3
        && install_code_crc(&[
            0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
        ]) == 0x90D4
        && install_code_crc(&[]) == 0,
    "the install-code CRC is not CRC-16/X-25"
);

/// Validate an installation code and derive its preconfigured link key.
///
/// The input includes the trailing 2-byte little-endian CRC. The complete
/// validated value, including that CRC, is the AES-MMO hash input.
///
/// # Errors
///
/// [`InstallCodeError::InvalidLength`] or [`InstallCodeError::InvalidCrc`]
/// for a code that is not valid.
#[inline]
pub fn derive_install_code_key(code: &[u8]) -> Result<AesKey, InstallCodeError> {
    derive_install_code_key_with(&mut SoftwareAesProvider::new(), code)
}

/// [`derive_install_code_key`] using a platform-provided AES implementation.
///
/// # Errors
///
/// [`InstallCodeError::InvalidLength`] or [`InstallCodeError::InvalidCrc`]
/// for a code that is not valid, [`InstallCodeError::CipherFailure`] if the
/// provider's cipher fails.
#[inline]
pub fn derive_install_code_key_with<P>(provider: &mut P, code: &[u8]) -> Result<AesKey, InstallCodeError>
where
    P: ForwardAesProvider,
{
    let Some((data, crc)) = code.split_last_chunk::<2>().filter(|_| matches!(code.len(), 8 | 10 | 14 | 18)) else {
        return Err(InstallCodeError::InvalidLength);
    };
    if install_code_crc(data) != u16::from_le_bytes(*crc) {
        return Err(InstallCodeError::InvalidCrc);
    }

    aes_mmo_hash_with(provider, code).or(Err(InstallCodeError::CipherFailure))
}

/// Encrypt a Zigbee payload with AES-128-CCM* using M=4 and L=2.
///
/// The returned buffer contains the encrypted payload followed by its
/// four-byte MIC, or is `None` if `aad` or `plaintext` is too long. This
/// implementation uses fixed-size stack buffers to remain suitable for
/// memory-constrained targets.
#[inline]
#[must_use = "the sealed payload is only computed"]
pub fn ccm_star_encrypt(
    key: &AesKey,
    nonce: &[u8; CCM_STAR_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Option<Vec<u8, CCM_STAR_BUFFER_CAPACITY>> {
    let Ok(sealed) = ccm_star_encrypt_with(&mut SoftwareAes128::new(key), nonce, aad, plaintext);
    sealed
}

/// Authenticate and decrypt a Zigbee AES-128-CCM* payload using M=4 and L=2.
///
/// `None` if a length is out of range or the MIC does not match.
#[inline]
#[must_use = "the opened payload is only computed"]
pub fn ccm_star_decrypt(
    key: &AesKey,
    nonce: &[u8; CCM_STAR_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_mic: &[u8],
) -> Option<Vec<u8, CCM_STAR_BUFFER_CAPACITY>> {
    let Ok(opened) = ccm_star_decrypt_with(&mut SoftwareAes128::new(key), nonce, aad, ciphertext_and_mic);
    opened
}

/// Generic form of [`ccm_star_encrypt`] over any [`Aes128Forward`].
///
/// `cipher` is [`SoftwareAes128`] or a platform hardware backend. The outer
/// [`Result`] carries `cipher`'s own hardware/timeout errors (impossible for
/// [`SoftwareAes128`], whose `Error` is [`Infallible`]); the inner [`Option`]
/// preserves this crate's existing "invalid input length" contract exactly as
/// [`ccm_star_encrypt`] already documents.
///
/// # Errors
///
/// `cipher`'s error, if it fails.
#[inline]
pub fn ccm_star_encrypt_with<C>(
    cipher: &mut C,
    nonce: &[u8; CCM_STAR_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Option<Vec<u8, CCM_STAR_BUFFER_CAPACITY>>, C::Error>
where
    C: Aes128Forward,
{
    if plaintext.len() > CCM_STAR_MAX_PLAINTEXT_LEN || aad.len() > CCM_STAR_MAX_AAD_LEN {
        return Ok(None);
    }

    let tag = ccm_mac(cipher, nonce, aad, plaintext)?;
    let mic = ccm_mic(cipher, nonce, &tag)?;

    let mut output = Vec::new();
    let Ok(()) = output.extend_from_slice(plaintext) else {
        return Ok(None);
    };
    ccm_ctr_xor(cipher, nonce, &mut output)?;
    let Ok(()) = output.extend_from_slice(&mic) else {
        return Ok(None);
    };
    Ok(Some(output))
}

/// Generic form of [`ccm_star_decrypt`].
///
/// See [`ccm_star_encrypt_with`] for the `Result`-of-`Option` contract.
///
/// # Errors
///
/// `cipher`'s error, if it fails.
#[inline]
pub fn ccm_star_decrypt_with<C>(
    cipher: &mut C,
    nonce: &[u8; CCM_STAR_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_mic: &[u8],
) -> Result<Option<Vec<u8, CCM_STAR_BUFFER_CAPACITY>>, C::Error>
where
    C: Aes128Forward,
{
    let Some((ciphertext, mic)) = ciphertext_and_mic.split_last_chunk::<CCM_STAR_MIC_LEN>() else {
        return Ok(None);
    };
    if ciphertext.len() > CCM_STAR_MAX_PLAINTEXT_LEN || aad.len() > CCM_STAR_MAX_AAD_LEN {
        return Ok(None);
    }

    let mut output = Vec::new();
    let Ok(()) = output.extend_from_slice(ciphertext) else {
        return Ok(None);
    };
    ccm_ctr_xor(cipher, nonce, &mut output)?;

    let tag = ccm_mac(cipher, nonce, aad, &output)?;
    let expected_mic = ccm_mic(cipher, nonce, &tag)?;
    if !constant_time_mic_eq(expected_mic, *mic) {
        return Ok(None);
    }
    Ok(Some(output))
}

/// One AES-MMO compression: `hash = Encrypt(hash, message) XOR message`.
fn aes_mmo_compress<P>(provider: &mut P, hash: &mut AesKey, message: &[u8; 16]) -> Result<(), AesMmoError>
where
    P: ForwardAesProvider,
{
    let mut encrypted = *message;
    provider.forward_cipher(hash).encrypt_block(&mut encrypted).or(Err(AesMmoError::CipherFailure))?;
    xor_into(&mut encrypted, message);
    *hash = encrypted;
    Ok(())
}

/// The counter block `A_i` for `counter = i`.
const fn build_ai(nonce: &[u8; CCM_STAR_NONCE_LEN], counter: u16) -> [u8; 16] {
    let mut block = [0_u8; 16];
    block[0] = CCM_AI_FLAGS;
    block[1..14].copy_from_slice(nonce);
    block[14..].copy_from_slice(&counter.to_be_bytes());
    block
}

/// XOR the CTR keystream (`A_1`, `A_2`, ...) into `data`.
fn ccm_ctr_xor<C>(cipher: &mut C, nonce: &[u8; CCM_STAR_NONCE_LEN], data: &mut [u8]) -> Result<(), C::Error>
where
    C: Aes128Forward,
{
    let mut counter = 1_u16;
    for chunk in data.chunks_mut(16) {
        let mut key_stream = build_ai(nonce, counter);
        cipher.encrypt_block(&mut key_stream)?;
        xor_into(chunk, &key_stream);
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// The CBC-MAC tag `T` over `B_0`, the length-prefixed `aad` and `payload`,
/// each zero padded to whole blocks.
fn ccm_mac<C>(
    cipher: &mut C,
    nonce: &[u8; CCM_STAR_NONCE_LEN],
    aad: &[u8],
    payload: &[u8],
) -> Result<[u8; 16], C::Error>
where
    C: Aes128Forward,
{
    let mut tag = [0_u8; 16];
    tag[0] = if aad.is_empty() { CCM_B0_FLAGS_NO_ADATA } else { CCM_B0_FLAGS_ADATA };
    tag[1..14].copy_from_slice(nonce);
    tag[14..].copy_from_slice(&length_field(payload.len()));
    cipher.encrypt_block(&mut tag)?;

    if !aad.is_empty() {
        // The first block holds the two-byte length and up to 14 AAD bytes.
        let (first, rest) = aad.split_at(aad.len().min(14));
        let mut block = [0_u8; 16];
        block[..2].copy_from_slice(&length_field(aad.len()));
        copy_prefix(&mut block[2..], first);
        mac_fold(cipher, &mut tag, &block)?;
        mac_blocks(cipher, &mut tag, rest)?;
    }
    mac_blocks(cipher, &mut tag, payload)?;
    Ok(tag)
}

/// The MIC `U`: the first `M` bytes of `tag` XOR `Encrypt(A_0)`.
fn ccm_mic<C>(
    cipher: &mut C,
    nonce: &[u8; CCM_STAR_NONCE_LEN],
    tag: &[u8; 16],
) -> Result<[u8; CCM_STAR_MIC_LEN], C::Error>
where
    C: Aes128Forward,
{
    let mut s0 = build_ai(nonce, 0);
    cipher.encrypt_block(&mut s0)?;
    xor_into(&mut s0, tag);
    let mut mic = [0_u8; CCM_STAR_MIC_LEN];
    copy_prefix(&mut mic, &s0);
    Ok(mic)
}

/// Compare two MICs in time independent of where they differ.
fn constant_time_mic_eq(expected: [u8; CCM_STAR_MIC_LEN], actual: [u8; CCM_STAR_MIC_LEN]) -> bool {
    expected.iter().zip(actual).fold(0_u8, |difference, (&left, right)| difference | (left ^ right)) == 0
}

/// Copy the bytes of `source` to the start of `target`, as far as both reach.
fn copy_prefix<'source, I>(target: &mut [u8], source: I)
where
    I: IntoIterator<Item = &'source u8>,
{
    for (slot, &byte) in target.iter_mut().zip(source) {
        *slot = byte;
    }
}

/// The two-byte big-endian length field of CCM* (`L = 2`) for `len`.
///
/// Both callers have bounded `len` below 2^16 first, so the field holds it
/// exactly.
const fn length_field(len: usize) -> [u8; 2] {
    let [.., high, low] = len.to_be_bytes();
    [high, low]
}

/// Fold `data` into the CBC-MAC `tag`, the last block zero padded.
fn mac_blocks<C>(cipher: &mut C, tag: &mut [u8; 16], data: &[u8]) -> Result<(), C::Error>
where
    C: Aes128Forward,
{
    for chunk in data.chunks(16) {
        let mut block = [0_u8; 16];
        copy_prefix(&mut block, chunk);
        mac_fold(cipher, tag, &block)?;
    }
    Ok(())
}

/// One CBC-MAC step: `tag = Encrypt(tag XOR block)`.
fn mac_fold<C>(cipher: &mut C, tag: &mut [u8; 16], block: &[u8; 16]) -> Result<(), C::Error>
where
    C: Aes128Forward,
{
    xor_into(tag, block);
    cipher.encrypt_block(tag)
}

/// XOR `source` into the start of `target`, as far as both reach.
fn xor_into(target: &mut [u8], source: &[u8]) {
    for (slot, &byte) in target.iter_mut().zip(source) {
        *slot ^= byte;
    }
}

#[cfg(test)]
mod install_code_tests {
    use super::*;

    const SILABS_INSTALL_CODE: [u8; 18] =
        [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xD4, 0x90];

    #[test]
    fn install_code_crc_matches_silicon_labs_vectors() {
        assert_eq!(
            install_code_crc(&[
                0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5, 0x05,
            ]),
            0xB5C3
        );
        assert_eq!(install_code_crc(&SILABS_INSTALL_CODE[..16]), 0x90D4);
    }

    #[test]
    fn install_code_derivation_matches_silicon_labs_link_key() {
        assert_eq!(
            derive_install_code_key(&SILABS_INSTALL_CODE),
            Ok([0xFA, 0x80, 0x81, 0xCA, 0xAA, 0x41, 0xD5, 0xAD, 0xE9, 0xB5, 0x65, 0x87, 0x99, 0x26, 0x8B, 0x88,])
        );
    }

    #[test]
    fn install_code_validation_is_fail_closed() {
        let mut corrupted = SILABS_INSTALL_CODE;
        corrupted[0] ^= 1;
        assert_eq!(derive_install_code_key(&corrupted), Err(InstallCodeError::InvalidCrc));
        assert_eq!(derive_install_code_key(&SILABS_INSTALL_CODE[..17]), Err(InstallCodeError::InvalidLength));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroize_clears_every_byte() {
        let mut key = [0xA5_u8; 16];
        super::zeroize_key(&mut key);
        assert_eq!(key, [0_u8; 16]);
        let mut buf = [0x5A_u8; 37];
        super::zeroize(&mut buf[3..]);
        assert_eq!(&buf[..3], &[0x5A; 3]);
        assert!(buf[3..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn nwk_golden_vector_matches_independent_ccm() {
        let key = [0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D];
        let nonce = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08, 0x01, 0x00, 0x00, 0x00, 0x2D];
        let expected = [
            0xAC, 0x17, 0x74, 0xEC, 0x17, 0x76, 0xC2, 0x7C, 0x41, 0xEE, 0x31, 0x0A, 0xE0, 0x0B, 0x5B, 0x5A, 0xA0, 0x05,
            0xC9,
        ];

        let encrypted = assert_some!(ccm_star_encrypt(&key, &nonce, b"NWK-HDR+AUX", b"hello-nwk-frame"));
        assert_eq!(encrypted.as_slice(), expected);
        let decrypted = assert_some!(ccm_star_decrypt(&key, &nonce, b"NWK-HDR+AUX", &encrypted));
        assert_eq!(decrypted.as_slice(), b"hello-nwk-frame");
    }

    #[test]
    fn captured_aps_vector_matches_independent_ccm() {
        let key = [0x4B, 0xAB, 0x0F, 0x17, 0x3E, 0x14, 0x34, 0xA2, 0xD5, 0x72, 0xE1, 0xC1, 0xEF, 0x47, 0x87, 0x82];
        let nonce = [0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84, 0x53, 0x50, 0x0B, 0x00, 0x35];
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

        let encrypted = assert_some!(ccm_star_encrypt(&key, &nonce, &aad, &plaintext));
        assert_eq!(encrypted.as_slice(), expected);
        let decrypted = assert_some!(ccm_star_decrypt(&key, &nonce, &aad, &encrypted));
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn no_aad_round_trip() {
        let key = [0x10; 16];
        let nonce = [0x20; CCM_STAR_NONCE_LEN];
        let plaintext = b"no-aad-here";
        let encrypted = assert_some!(ccm_star_encrypt(&key, &nonce, &[], plaintext));
        let decrypted = assert_some!(ccm_star_decrypt(&key, &nonce, &[], &encrypted));
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn ciphertext_and_aad_tampering_are_rejected() {
        let key = [0x42; 16];
        let nonce = [0x7E; CCM_STAR_NONCE_LEN];
        let aad = [1, 2, 3, 4];
        let plaintext = [0xAB; 16];
        let mut tampered = assert_some!(ccm_star_encrypt(&key, &nonce, &aad, &plaintext));

        *assert_some!(tampered.first_mut()) ^= 1;
        assert!(ccm_star_decrypt(&key, &nonce, &aad, &tampered).is_none());

        let encrypted = assert_some!(ccm_star_encrypt(&key, &nonce, &aad, &plaintext));
        assert!(ccm_star_decrypt(&key, &nonce, &[1, 2, 3, 5], &encrypted).is_none());
    }

    #[test]
    fn invalid_lengths_are_rejected() {
        let key = [0_u8; 16];
        let nonce = [0_u8; CCM_STAR_NONCE_LEN];
        assert!(ccm_star_encrypt(&key, &nonce, &[], &[0_u8; CCM_STAR_MAX_PLAINTEXT_LEN + 1]).is_none());
        assert!(ccm_star_decrypt(&key, &nonce, &[], &[0_u8; 3]).is_none());
        assert!(ccm_star_decrypt(&key, &nonce, &[], &[0_u8; CCM_STAR_BUFFER_CAPACITY + 1]).is_none());
    }

    /// [`ccm_star_encrypt`]/[`ccm_star_decrypt`] are documented as thin
    /// wrappers around [`ccm_star_encrypt_with`]/[`ccm_star_decrypt_with`]
    /// with [`SoftwareAes128`] — confirm that isn't just true by
    /// construction (both call sites share the same helpers) but that the
    /// generic entry points really do reproduce the exact golden vector a
    /// caller supplying its own [`Aes128Forward`] backend would get,
    /// including unwrapping the `Result` layer that only a fallible
    /// (e.g. hardware) backend would ever populate with an `Err`.
    #[test]
    fn generic_with_api_matches_default_wrapper_on_the_aps_golden_vector() {
        let key = [0x4B, 0xAB, 0x0F, 0x17, 0x3E, 0x14, 0x34, 0xA2, 0xD5, 0x72, 0xE1, 0xC1, 0xEF, 0x47, 0x87, 0x82];
        let nonce = [0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84, 0x53, 0x50, 0x0B, 0x00, 0x35];
        let aad = [0x21, 0x95, 0x35, 0x53, 0x50, 0x0B, 0x00, 0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84];
        let plaintext = [
            0x05, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
        ];

        let mut cipher = SoftwareAes128::new(&key);
        let Ok(sealed) = ccm_star_encrypt_with(&mut cipher, &nonce, &aad, &plaintext);
        let via_generic = assert_some!(sealed, "valid lengths");
        let via_wrapper = assert_some!(ccm_star_encrypt(&key, &nonce, &aad, &plaintext));
        assert_eq!(via_generic, via_wrapper);

        cipher = SoftwareAes128::new(&key);
        let Ok(decrypted_generic) = ccm_star_decrypt_with(&mut cipher, &nonce, &aad, &via_generic);
        assert_eq!(assert_some!(decrypted_generic, "valid MIC").as_slice(), plaintext);
    }

    /// The inner `Option` contract (invalid lengths / rejected input) is
    /// preserved through the generic entry point too, not just the
    /// existing free-function wrappers.
    #[test]
    fn generic_with_api_preserves_invalid_length_and_tamper_rejection() {
        let key = [0x11; 16];
        let nonce = [0x22; CCM_STAR_NONCE_LEN];
        let mut cipher = SoftwareAes128::new(&key);
        let Ok(too_long) = ccm_star_encrypt_with(&mut cipher, &nonce, &[], &[0_u8; CCM_STAR_MAX_PLAINTEXT_LEN + 1]);
        assert!(too_long.is_none());

        cipher = SoftwareAes128::new(&key);
        let Ok(encrypted) = ccm_star_encrypt_with(&mut cipher, &nonce, &[], b"tamper-me");
        let mut tampered = assert_some!(encrypted, "valid lengths");
        *assert_some!(tampered.first_mut()) ^= 1;
        cipher = SoftwareAes128::new(&key);
        let Ok(opened) = ccm_star_decrypt_with(&mut cipher, &nonce, &[], &tampered);
        assert!(opened.is_none());
    }

    /// The [`ForwardAesProvider`] default hands back a cipher that drives
    /// `ccm_star_*_with` to byte-identical output as the plain
    /// [`ccm_star_encrypt`] wrapper — this is the seam every platform's
    /// software path (and the not-`_with` `zigbee-nwk`/`zigbee-aps`
    /// wrappers) rides on, so pin it against the captured APS golden
    /// vector.
    #[test]
    fn software_provider_matches_plain_wrapper() {
        let key = [0x4B, 0xAB, 0x0F, 0x17, 0x3E, 0x14, 0x34, 0xA2, 0xD5, 0x72, 0xE1, 0xC1, 0xEF, 0x47, 0x87, 0x82];
        let nonce = [0xF2, 0xA6, 0xC9, 0xFE, 0xFF, 0x27, 0x71, 0x84, 0x53, 0x50, 0x0B, 0x00, 0x35];
        let aad = [0x21, 0x95, 0x35, 0x53, 0x50, 0x0B, 0x00];
        let plaintext = [0x05, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];

        // The provider's RPITIT return type erases the concrete `Error`, so
        // the results are checked through `ok()`.
        let mut provider = SoftwareAesProvider::new();
        let via_provider = assert_some!(
            ccm_star_encrypt_with(&mut provider.forward_cipher(&key), &nonce, &aad, &plaintext).ok().flatten(),
            "software is infallible, valid lengths"
        );
        let via_wrapper = assert_some!(ccm_star_encrypt(&key, &nonce, &aad, &plaintext));
        assert_eq!(via_provider, via_wrapper);

        // And it round-trips through the provider-driven decrypt too.
        let decrypted = assert_some!(
            ccm_star_decrypt_with(&mut provider.forward_cipher(&key), &nonce, &aad, &via_provider).ok().flatten(),
            "software is infallible, valid MIC"
        );
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    /// A "hardware-shaped" provider — one whose cipher owns a bounded,
    /// fallible [`Aes128Forward::Error`] like a platform AES engine —
    /// computing the *same* AES math must produce the *same* CCM* output as
    /// the software provider. This is the host stand-in for the on-silicon
    /// known-answer equivalence: it proves the generic `ccm_star_*_with`
    /// plumbing is agnostic to the backend's error type, and that a fallible
    /// backend's `Err` is surfaced (not swallowed) by threading it back out of
    /// the outer `Result`.
    #[test]
    fn fallible_provider_is_equivalent_and_surfaces_errors() {
        /// Wraps [`SoftwareAes128`] but reports a non-[`Infallible`] error,
        /// optionally failing on the Nth block to model a hardware timeout.
        struct FlakyCipher {
            /// Blocks encrypted so far, the failed one included.
            calls:   u32,
            /// The block, counted from 1, that fails.
            fail_at: Option<u32>,
            /// The cipher of the blocks that do not fail.
            inner:   SoftwareAes128,
        }
        /// The error of [`FlakyCipher`].
        #[derive(Debug, PartialEq)]
        struct FakeHwError;
        impl Aes128Forward for FlakyCipher {
            type Error = FakeHwError;

            fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), Self::Error> {
                self.calls = self.calls.strict_add(1);
                if self.fail_at == Some(self.calls) {
                    return Err(FakeHwError);
                }
                let Ok(()) = self.inner.encrypt_block(block);
                Ok(())
            }
        }
        /// Hands out [`FlakyCipher`]s.
        struct FlakyProvider {
            /// The block, counted from 1, at which each cipher fails.
            fail_at: Option<u32>,
        }
        impl ForwardAesProvider for FlakyProvider {
            fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ {
                FlakyCipher { inner: SoftwareAes128::new(key), fail_at: self.fail_at, calls: 0 }
            }
        }

        let key = [0x33; 16];
        let nonce = [0x44; CCM_STAR_NONCE_LEN];
        let aad = [1, 2, 3, 4, 5];
        let plaintext = b"equivalence-across-backends";

        // Equivalent output to software when the backend does not fail.
        // (The provider's RPITIT return type erases the concrete `Error`,
        // so the result is checked through `ok()`.)
        let mut good = FlakyProvider { fail_at: None };
        let hardware = assert_some!(
            ccm_star_encrypt_with(&mut good.forward_cipher(&key), &nonce, &aad, plaintext).ok().flatten(),
            "no failure requested, valid lengths"
        );
        let software = assert_some!(ccm_star_encrypt(&key, &nonce, &aad, plaintext));
        assert_eq!(hardware, software);

        // A backend failure is surfaced as `Err`, never as a silent
        // success or a software fall-back. Drive the concrete cipher
        // directly so its `FakeHwError` is nameable here.
        let mut failing = FlakyCipher { inner: SoftwareAes128::new(&key), fail_at: Some(1), calls: 0 };
        assert_eq!(ccm_star_encrypt_with(&mut failing, &nonce, &aad, plaintext), Err(FakeHwError));
    }
}
