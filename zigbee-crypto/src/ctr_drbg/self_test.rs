//! One known-answer vector for an on-target self-test.
//!
//! NIST CAVP `drbgvectors_no_reseed/CTR_DRBG.rsp` (CAVS 14.3),
//! `[AES-128 no df]`, `[PredictionResistance = False]`, no personalization or
//! additional input, `COUNT = 0`: instantiate, generate 512 bits (discarded),
//! generate 512 bits.

use super::{CtrDrbg, DrbgError, SEED_LEN};
use crate::{ForwardAesProvider, zeroize};

/// `EntropyInput`.
pub const ENTROPY_INPUT: [u8; SEED_LEN] = [
    0xCE, 0x50, 0xF3, 0x3D, 0xA5, 0xD4, 0xC1, 0xD3, 0xD4, 0x00, 0x4E, 0xB3, 0x52, 0x44, 0xB7, 0xF2, 0xCD, 0x7F, 0x2E,
    0x50, 0x76, 0xFB, 0xF6, 0x78, 0x0A, 0x7F, 0xF6, 0x34, 0xB2, 0x49, 0xA5, 0xFC,
];
/// `ReturnedBits` (the second 512-bit generate).
pub const RETURNED_BITS: [u8; 64] = [
    0x65, 0x45, 0xC0, 0x52, 0x9D, 0x37, 0x24, 0x43, 0xB3, 0x92, 0xCE, 0xB3, 0xAE, 0x3A, 0x99, 0xA3, 0x0F, 0x96, 0x3E,
    0xAF, 0x31, 0x32, 0x80, 0xF1, 0xD1, 0xA1, 0xE8, 0x7F, 0x9D, 0xB3, 0x73, 0xD3, 0x61, 0xE7, 0x5D, 0x18, 0x01, 0x82,
    0x66, 0x49, 0x9C, 0xCC, 0xD6, 0x4D, 0x9B, 0xBB, 0x8D, 0xE0, 0x18, 0x5F, 0x21, 0x33, 0x83, 0x08, 0x0F, 0xAD, 0xDE,
    0xC4, 0x6B, 0xAE, 0x1F, 0x78, 0x4E, 0x5A,
];

/// Failure of [`run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// The DRBG failed with this error.
    Drbg(DrbgError),
    /// The DRBG returned other bits than [`RETURNED_BITS`].
    Mismatch,
}

/// Run the vector through `aes`.
///
/// Nothing from the test leaks into a live DRBG: the test instance is wiped
/// on drop.
///
/// # Errors
///
/// [`Failure::Drbg`] if the DRBG fails, [`Failure::Mismatch`] if it returns
/// other bits than [`RETURNED_BITS`].
#[inline]
pub fn run<P>(aes: &mut P) -> Result<(), Failure>
where
    P: ForwardAesProvider,
{
    let mut drbg = CtrDrbg::instantiate(aes, &ENTROPY_INPUT, None, 2).map_err(Failure::Drbg)?;
    let mut output = [0_u8; 64];
    drbg.generate(aes, &mut output, None).map_err(Failure::Drbg)?;
    drbg.generate(aes, &mut output, None).map_err(Failure::Drbg)?;
    let matches = output == RETURNED_BITS;
    zeroize(&mut output);
    if matches { Ok(()) } else { Err(Failure::Mismatch) }
}
