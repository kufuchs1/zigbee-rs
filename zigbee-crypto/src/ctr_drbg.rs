//! NIST SP 800-90A Rev. 1 `CTR_DRBG` with AES-128, no derivation function.
//!
//! `seedlen = keylen + blocklen = 256` bits and `ctr_len = blocklen`. The
//! entropy input must therefore be a 256-bit *full-entropy* string
//! (SP 800-90A 10.2.1.3.1): the caller conditions its noise source first
//! (e.g. with the SP 800-90B CBC-MAC vetted conditioning component). There is
//! no nonce in the no-df construction; an optional personalization string of
//! up to 256 bits is added to the seed material with XOR.
//!
//! The block cipher comes from a [`ForwardAesProvider`], so a platform AES
//! engine serves the DRBG through the same owner as CCM*: the DRBG keeps only
//! its working state (`Key`, `V`, `reseed_counter`) and borrows the provider
//! for each operation. A cipher error is never hidden: the operation fails,
//! the working state is wiped (the DRBG becomes uninstantiated) and any
//! partially generated output is zeroised before the error is returned.
//!
//! Prediction resistance is not provided by this type: the caller decides
//! when to [`reseed`](CtrDrbg::reseed) with fresh entropy. Backtracking
//! resistance is inherent: every generate request ends with the `Update`
//! step.

pub mod self_test;

use crate::{Aes128Forward as _, AesKey, ForwardAesProvider, copy_prefix, xor_into, zeroize};

/// AES block length in bytes.
pub const BLOCK_LEN: usize = 16;
/// SP 800-90A Table 3: at most 2^19 bits per generate request.
pub const MAX_REQUEST_BYTES: usize = 1 << 16;
/// SP 800-90A Table 3 bound on `reseed_interval` (2^48 requests).
pub const MAX_RESEED_INTERVAL: u64 = 1 << 48;
/// `seedlen` in bytes (entropy input and personalization string length).
pub const SEED_LEN: usize = 32;

/// Working state of an instantiated AES-128 `CTR_DRBG` (no df).
///
/// Dropping it wipes `Key` and `V`.
pub struct CtrDrbg {
    /// `Key`.
    key:             AesKey,
    /// `reseed_counter`: generate requests since the last (re)seed, plus one.
    reseed_counter:  u64,
    /// `reseed_interval`: the most generate requests between two seeds.
    reseed_interval: u64,
    /// `V`, the counter block.
    value:           [u8; BLOCK_LEN],
}

/// Failure of a DRBG operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DrbgError {
    /// The block cipher failed; the DRBG was uninstantiated.
    Cipher,
    /// A `reseed_interval` of zero or above [`MAX_RESEED_INTERVAL`].
    InvalidReseedInterval,
    /// More than [`MAX_REQUEST_BYTES`] requested in one generate call.
    RequestTooLarge,
    /// `reseed_counter` exceeded `reseed_interval`; reseed before generating.
    ReseedRequired,
}

impl CtrDrbg {
    /// The counter-mode loop shared by `Update` (10.2.1.2 step 2) and
    /// `Generate` (10.2.1.5.1 step 4).
    ///
    /// `V = (V + 1) mod 2^128`, then the next output block is
    /// `Encrypt(Key, V)`, until `output` is full (the last block truncated).
    /// A cipher error zeroises `output`, wipes the state and returns
    /// [`DrbgError::Cipher`].
    fn ctr_blocks<P>(&mut self, aes: &mut P, output: &mut [u8]) -> Result<(), DrbgError>
    where
        P: ForwardAesProvider,
    {
        let mut block = [0_u8; BLOCK_LEN];
        let encrypted = {
            let mut cipher = aes.forward_cipher(&self.key);
            output.chunks_mut(BLOCK_LEN).try_for_each(|chunk| {
                increment(&mut self.value);
                block = self.value;
                cipher.encrypt_block(&mut block).ok()?;
                copy_prefix(chunk, &block);
                Some(())
            })
        };
        zeroize(&mut block);
        if encrypted.is_none() {
            zeroize(output);
            self.wipe();
            return Err(DrbgError::Cipher);
        }
        Ok(())
    }

    /// `CTR_DRBG_Generate_algorithm` (10.2.1.5.1) for `output.len()` bytes.
    ///
    /// On any error `output` is zeroised; on a cipher error the DRBG state is
    /// also wiped.
    ///
    /// # Errors
    ///
    /// [`DrbgError::ReseedRequired`] once the reseed interval is used up (or
    /// the state was wiped), [`DrbgError::RequestTooLarge`] for more than
    /// [`MAX_REQUEST_BYTES`], and [`DrbgError::Cipher`] if the cipher fails.
    #[inline]
    pub fn generate<P>(
        &mut self,
        aes: &mut P,
        output: &mut [u8],
        additional_input: Option<&[u8; SEED_LEN]>,
    ) -> Result<(), DrbgError>
    where
        P: ForwardAesProvider,
    {
        let result = self.generate_inner(aes, output, additional_input);
        if result.is_err() {
            zeroize(output);
        }
        result
    }

    /// [`Self::generate`] up to the zeroisation of `output` on an error.
    fn generate_inner<P>(
        &mut self,
        aes: &mut P,
        output: &mut [u8],
        additional_input: Option<&[u8; SEED_LEN]>,
    ) -> Result<(), DrbgError>
    where
        P: ForwardAesProvider,
    {
        if self.reseed_required() {
            return Err(DrbgError::ReseedRequired);
        }
        if output.len() > MAX_REQUEST_BYTES {
            return Err(DrbgError::RequestTooLarge);
        }
        if additional_input.is_some() {
            self.update(aes, additional_input)?;
        }

        self.ctr_blocks(aes, output)?;

        // Step 6: Update(additional_input), with a zero string when absent.
        self.update(aes, additional_input)?;
        // At most `reseed_interval`, at most 2^48, here: no overflow.
        self.reseed_counter = self.reseed_counter.saturating_add(1);
        Ok(())
    }

    /// `CTR_DRBG_Instantiate_algorithm` (10.2.1.3.1): `Key = 0`, `V = 0`,
    /// then `Update(entropy_input XOR personalization_string)`.
    ///
    /// `entropy_input` must carry full entropy; it is not retained.
    ///
    /// # Errors
    ///
    /// [`DrbgError::InvalidReseedInterval`] for a `reseed_interval` of zero or
    /// above [`MAX_RESEED_INTERVAL`], [`DrbgError::Cipher`] if the cipher
    /// fails.
    #[inline]
    pub fn instantiate<P>(
        aes: &mut P,
        entropy_input: &[u8; SEED_LEN],
        personalization: Option<&[u8; SEED_LEN]>,
        reseed_interval: u64,
    ) -> Result<Self, DrbgError>
    where
        P: ForwardAesProvider,
    {
        if reseed_interval == 0 || reseed_interval > MAX_RESEED_INTERVAL {
            return Err(DrbgError::InvalidReseedInterval);
        }
        let mut drbg = Self { key: [0; 16], value: [0; BLOCK_LEN], reseed_counter: 1, reseed_interval };
        // From `Key = 0, V = 0` the instantiate steps are exactly the reseed
        // steps, with the personalization string as `additional_input`.
        drbg.reseed(aes, entropy_input, personalization)?;
        Ok(drbg)
    }

    /// Generate requests served since the last (re)seed.
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn requests_since_seed(&self) -> u64 { self.reseed_counter.saturating_sub(1) }

    /// `CTR_DRBG_Reseed_algorithm` (10.2.1.4.1):
    /// `Update(entropy_input XOR additional_input)`, `reseed_counter = 1`.
    ///
    /// On a cipher error the state is wiped and the DRBG must be
    /// re-instantiated.
    ///
    /// # Errors
    ///
    /// [`DrbgError::Cipher`] if the cipher fails.
    #[inline]
    pub fn reseed<P>(
        &mut self,
        aes: &mut P,
        entropy_input: &[u8; SEED_LEN],
        additional_input: Option<&[u8; SEED_LEN]>,
    ) -> Result<(), DrbgError>
    where
        P: ForwardAesProvider,
    {
        let mut seed_material = *entropy_input;
        if let Some(additional) = additional_input {
            xor_into(&mut seed_material, additional);
        }
        let result = self.update(aes, Some(&seed_material));
        zeroize(&mut seed_material);
        result?;
        self.reseed_counter = 1;
        Ok(())
    }

    /// Whether the next [`Self::generate`] call needs a reseed first.
    #[inline]
    #[must_use = "the state is only read"]
    pub const fn reseed_required(&self) -> bool { self.reseed_counter > self.reseed_interval }

    /// `CTR_DRBG_Update` (10.2.1.2). `None` means `provided_data = 0^seedlen`.
    fn update<P>(&mut self, aes: &mut P, provided_data: Option<&[u8; SEED_LEN]>) -> Result<(), DrbgError>
    where
        P: ForwardAesProvider,
    {
        let mut temp = [0_u8; SEED_LEN];
        self.ctr_blocks(aes, &mut temp)?;
        if let Some(data) = provided_data {
            xor_into(&mut temp, data);
        }
        self.key.copy_from_slice(&temp[..16]);
        self.value.copy_from_slice(&temp[16..]);
        zeroize(&mut temp);
        Ok(())
    }

    /// Wipe the working state; the DRBG can no longer generate.
    fn wipe(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.value);
        self.reseed_counter = u64::MAX;
        self.reseed_interval = 0;
    }
}

impl Drop for CtrDrbg {
    #[inline]
    fn drop(&mut self) { self.wipe(); }
}

/// `V = (V + 1) mod 2^128`, big-endian.
fn increment(counter: &mut [u8; BLOCK_LEN]) {
    for byte in counter.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    //! Known answers from NIST CAVP `drbgtestvectors.zip` (CAVS 14.3, SP
    //! 800-90A), file `CTR_DRBG.rsp`, sections `[AES-128 no df]`
    //! `[PredictionResistance = False]` `[EntropyInputLen = 256]`
    //! `[NonceLen = 0]` `[ReturnedBitsLen = 512]`:
    //!
    //! * `drbgvectors_no_reseed`: Instantiate, Generate, Generate (the second
    //!   output is `ReturnedBits`);
    //! * `drbgvectors_pr_false`: Instantiate, Reseed(`EntropyInputReseed`,
    //!   `AdditionalInputReseed`), Generate, Generate.
    //!
    //! See
    //! <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-number-generators>.
    use super::*;
    use crate::{Aes128Forward, SoftwareAes128, SoftwareAesProvider};

    /// The cipher of [`FailingProvider`].
    struct FailingCipher<'budget> {
        /// Blocks left before the cipher fails.
        budget: &'budget mut usize,
        /// The cipher while the budget lasts.
        inner:  SoftwareAes128,
    }

    /// A cipher that fails after `budget` blocks.
    struct FailingProvider {
        /// Blocks left before the cipher fails.
        budget: usize,
    }

    /// One CAVP vector; an empty string is an absent input.
    struct Vector {
        /// `AdditionalInput` of the two generate calls.
        additional:      [&'static str; 2],
        /// `EntropyInput`.
        entropy:         &'static str,
        /// `PersonalizationString`.
        personalization: &'static str,
        /// `EntropyInputReseed` and `AdditionalInputReseed`, if reseeded.
        reseed:          Option<(&'static str, &'static str)>,
        /// `ReturnedBits`.
        returned:        &'static str,
    }

    impl Aes128Forward for FailingCipher<'_> {
        type Error = ();

        fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), ()> {
            *self.budget = self.budget.checked_sub(1).ok_or(())?;
            let Ok(()) = self.inner.encrypt_block(block);
            Ok(())
        }
    }

    impl ForwardAesProvider for FailingProvider {
        fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ {
            FailingCipher { inner: SoftwareAes128::new(key), budget: &mut self.budget }
        }
    }

    /// The `N` bytes written as hexadecimal digits in `text`.
    fn hex<const N: usize>(text: &str) -> [u8; N] {
        let mut digits = text.chars().map(|character| character.to_digit(16));
        let mut out = [0; N];
        for octet in &mut out {
            let value = digits
                .next()
                .flatten()
                .zip(digits.next().flatten())
                .map(|(high, low)| high.strict_mul(16).strict_add(low));
            assert!(value.is_some(), "two hexadecimal digits for each octet: {text}");
            *octet = value.and_then(|both| u8::try_from(both).ok()).unwrap_or_default();
        }
        assert!(digits.next().is_none(), "too long: {text}");
        out
    }

    /// A seed-length input, absent if `text` is empty.
    fn opt(text: &str) -> Option<[u8; SEED_LEN]> { (!text.is_empty()).then(|| hex(text)) }

    /// Run `vector` through the software AES and check its returned bits.
    fn check(vector: &Vector) {
        let mut aes = SoftwareAesProvider::new();
        let personalization = opt(vector.personalization);
        let mut drbg =
            assert_ok!(CtrDrbg::instantiate(&mut aes, &hex(vector.entropy), personalization.as_ref(), 1 << 20));
        if let Some((entropy, additional)) = vector.reseed {
            assert_eq!(drbg.reseed(&mut aes, &hex(entropy), opt(additional).as_ref()), Ok(()));
        }
        let mut output = [0_u8; 64];
        for additional in vector.additional {
            assert_eq!(drbg.generate(&mut aes, &mut output, opt(additional).as_ref()), Ok(()));
        }
        assert_eq!(output, hex::<64>(vector.returned));
    }

    #[test]
    fn cavp_no_reseed_vectors() {
        // [PersonalizationStringLen = 0] [AdditionalInputLen = 0] COUNT = 0
        check(&Vector {
            entropy:         "ce50f33da5d4c1d3d4004eb35244b7f2cd7f2e5076fbf6780a7ff634b249a5fc",
            personalization: "",
            reseed:          None,
            additional:      ["", ""],
            returned:        "6545c0529d372443b392ceb3ae3a99a30f963eaf313280f1d1a1e87f9db373d3\
                       61e75d18018266499cccd64d9bbb8de0185f213383080faddec46bae1f784e5a",
        });
        // COUNT = 1
        check(&Vector {
            entropy:         "a385f70a4d450321dfd18d8379ef8e7736fee5fbf0a0aea53b76696094e8aa93",
            personalization: "",
            reseed:          None,
            additional:      ["", ""],
            returned:        "1a062553ab60457ed1f1c52f5aca5a3be564a27545358c112ed92c6eae2cb759\
                       7cfcc2e0a5dd81c5bfecc941da5e8152a9010d4845170734676c8c1b6b3073a5",
        });
        // [PersonalizationStringLen = 0] [AdditionalInputLen = 256] COUNT = 0
        check(&Vector {
            entropy:         "6bd4f2ae649fc99350951ff0c5d460c1a9214154e7384975ee54b34b7cae0704",
            personalization: "",
            reseed:          None,
            additional:      [
                "ecd4893b979ac92db1894ae3724518a2f78cf2dbe2f6bbc6fda596df87c7a4ae",
                "b23e9188687c88768b26738862c4791fa52f92502e1f94bf66af017c4228a0dc",
            ],
            returned:        "5b2bf7a5c60d8ab6591110cbd61cd387b02de19784f496d1a109123d8b3562a5\
                       de2dd6d5d1aef957a6c4f371cecd93c15799d82e34d6a0dba7e915a27d8e65f3",
        });
        // [PersonalizationStringLen = 256] [AdditionalInputLen = 0] COUNT = 0
        check(&Vector {
            entropy:         "cee23de86a69c7ef57f6e1e12bd16e35e51624226fa19597bf93ec476a44b0f2",
            personalization: "a2ef16f226ea324f23abd59d5e3c660561c25e73638fe21c87566e86a9e04c3e",
            reseed:          None,
            additional:      ["", ""],
            returned:        "2a76d71b329f449c98dc08fff1d205a2fbd9e4ade120c7611c225c984eac8531\
                       288dd3049f3dc3bb3671501ab8fbf9ad49c86cce307653bd8caf29cb0cf07764",
        });
        // [PersonalizationStringLen = 256] [AdditionalInputLen = 256] COUNT = 0
        check(&Vector {
            entropy:         "50b96542a1f2b8b05074051fe8fb0e45adbbd5560e3594e12d485fe1bfcb741f",
            personalization: "820c3030f97b3ead81a93b88b871937278fd3d711d2085d9280cba394673b17e",
            reseed:          None,
            additional:      [
                "1f1632058806d6d8e231288f3b15a3c324e90ccef4891bd595f09c3e80e27469",
                "5cadc8bfd86d2a5d44f921f64c7d153001b9bdd7caa6618639b948ebfad5cb8a",
            ],
            returned:        "02b76a66f103e98d450e25e09c35337747d987471d2b3d81e03be24c7e985417\
                       a32acd72bc0a6eddd9871410dacb921c659249b4e2b368c4ac8580fb5db559bc",
        });
    }

    #[test]
    fn cavp_reseed_vectors() {
        // [PersonalizationStringLen = 0] [AdditionalInputLen = 0] COUNT = 0
        check(&Vector {
            entropy:         "ed1e7f21ef66ea5d8e2a85b9337245445b71d6393a4eecb0e63c193d0f72f9a9",
            personalization: "",
            reseed:          Some(("303fb519f0a4e17d6df0b6426aa0ecb2a36079bd48be47ad2a8dbfe48da3efad", "")),
            additional:      ["", ""],
            returned:        "f80111d08e874672f32f42997133a5210f7a9375e22cea70587f9cfafebe0f6a\
                       6aa2eb68e7dd9164536d53fa020fcab20f54caddfab7d6d91e5ffec1dfd8deaa",
        });
        // [PersonalizationStringLen = 0] [AdditionalInputLen = 256] COUNT = 0
        check(&Vector {
            entropy:         "6bc709aa4c975b0eccb922ce2110fa9b572403f9013dfd10f06a88d54d380002",
            personalization: "",
            reseed:          Some((
                "cf1af84eddd5bef666ea42bea6067a23e52742e24661f944ba2514fe052abf31",
                "a46988bad49b78c613c94e06a53b080bf6d20b7385bf4c782ad7cd145ddc9053",
            )),
            additional:      [
                "139d6f72bf1d0ec5bfdd245e013f5cdac85e3eca716196018b92133c00a07436",
                "240f1a5af7fc2e4d32ace635acba5947f3564ecbfd7516c479c0adda20747f26",
            ],
            returned:        "e727268a546c0c891cf53a70a92820ee9bbf728ad52f30625b2e28f0f6c906f6\
                       0ffd02f7d81623295950c04b63a48634eb41a5b4d649bdabff335ac3200690b0",
        });
        // [PersonalizationStringLen = 256] [AdditionalInputLen = 0] COUNT = 0
        check(&Vector {
            entropy:         "34cbc2b217f3d907fa2ad6a0d7a813b0fda1e17fbeed94b0e0a0abfbec947146",
            personalization: "e8fa4c5de825791e68180f2ba107e829c48299cb01be939cd0be76da120a91f2",
            reseed:          Some(("8326f8e9cfbd02eb076bbb9819d96a02386f80bf913c8e4a80361d82cafad52e", "")),
            additional:      ["", ""],
            returned:        "52f5e718bf48d99e498775c00378e545799bb2059aef0b74be573d8283f02b52\
                       93917913bc8f26fc23760a1c86c3f5c844857419868eafeb17c9248227d026b8",
        });
        // [PersonalizationStringLen = 256] [AdditionalInputLen = 256] COUNT = 0
        check(&Vector {
            entropy:         "289e5c8283cbd7dbe707255cb3cf2907d8a5ce5b347314966f9b2bebb1a1e200",
            personalization: "7f7b59f23510b976fe155d047525c94e2dacb30d77ac8b09281544dd815d5293",
            reseed:          Some((
                "98c522028f36fc6b85a8f3c003efd4b130dd90180ec81cf7c67d4c53d10f0022",
                "f7a0378328d939f0f8521e39409d7175d87319c7597a9050414f7adc392a328d",
            )),
            additional:      [
                "19c286f5b36194d1cc62c0188140bc9d61d2a9c5d88bb5aebc224bfb04dfca83",
                "820650c3201d347f5b20d3d25d1c8c7bef4d9f66a5a04c7dd9d669e95182a0c4",
            ],
            returned:        "79a79d44edada58e3fc12a4e36ae900eeace290265f01262f40f2958a70dcbd4\
                       d4185f708c088ede7ff8c8375f44f4012f2512d38328a5df171a17029d90f185",
        });
    }

    #[test]
    fn embedded_self_test_vector_passes() {
        assert_eq!(self_test::run(&mut SoftwareAesProvider::new()), Ok(()));
    }

    #[test]
    fn partial_blocks_are_a_prefix_of_full_blocks() {
        let mut aes = SoftwareAesProvider::new();
        let entropy = [7_u8; SEED_LEN];
        let mut first = assert_ok!(CtrDrbg::instantiate(&mut aes, &entropy, None, 8));
        let mut second = assert_ok!(CtrDrbg::instantiate(&mut aes, &entropy, None, 8));
        let mut full = [0_u8; 32];
        let mut partial = [0_u8; 21];
        assert_eq!(first.generate(&mut aes, &mut full, None), Ok(()));
        assert_eq!(second.generate(&mut aes, &mut partial, None), Ok(()));
        assert_eq!(full[..21], partial);
    }

    #[test]
    fn reseed_interval_is_enforced() {
        let mut aes = SoftwareAesProvider::new();
        let mut drbg = assert_ok!(CtrDrbg::instantiate(&mut aes, &[1; SEED_LEN], None, 2));
        let mut out = [0_u8; 16];
        assert_eq!(drbg.generate(&mut aes, &mut out, None), Ok(()));
        assert_eq!(drbg.generate(&mut aes, &mut out, None), Ok(()));
        assert!(drbg.reseed_required());
        out = [0xA5; 16];
        assert_eq!(drbg.generate(&mut aes, &mut out, None), Err(DrbgError::ReseedRequired));
        assert_eq!(out, [0; 16], "a refused request must not leave stale bytes");
        assert_eq!(drbg.reseed(&mut aes, &[2; SEED_LEN], None), Ok(()));
        assert_eq!(drbg.requests_since_seed(), 0);
        assert_eq!(drbg.generate(&mut aes, &mut out, None), Ok(()));
    }

    #[test]
    fn invalid_parameters_are_refused() {
        let mut aes = SoftwareAesProvider::new();
        assert!(matches!(
            CtrDrbg::instantiate(&mut aes, &[0; SEED_LEN], None, 0),
            Err(DrbgError::InvalidReseedInterval)
        ));
        assert!(matches!(
            CtrDrbg::instantiate(&mut aes, &[0; SEED_LEN], None, MAX_RESEED_INTERVAL + 1),
            Err(DrbgError::InvalidReseedInterval)
        ));
    }

    #[test]
    fn cipher_failure_wipes_state_and_output() {
        // Instantiate needs 2 blocks; then fail in the middle of generate.
        let mut failing = FailingProvider { budget: 3 };
        let mut drbg = assert_ok!(CtrDrbg::instantiate(&mut failing, &[3; SEED_LEN], None, 16));
        let mut out = [0xA5_u8; 48];
        assert_eq!(drbg.generate(&mut failing, &mut out, None), Err(DrbgError::Cipher));
        assert_eq!(out, [0; 48]);
        assert_eq!(drbg.key, [0; 16]);
        assert_eq!(drbg.value, [0; 16]);
        // The wiped DRBG refuses to generate even with a working cipher.
        let mut aes = SoftwareAesProvider::new();
        out = [0xA5; 48];
        assert_eq!(drbg.generate(&mut aes, &mut out, None), Err(DrbgError::ReseedRequired));
        assert_eq!(out, [0; 48]);
    }

    #[test]
    fn cipher_failure_during_instantiate_is_reported() {
        let mut aes = FailingProvider { budget: 1 };
        assert!(matches!(CtrDrbg::instantiate(&mut aes, &[3; SEED_LEN], None, 16), Err(DrbgError::Cipher)));
    }

    #[test]
    fn counter_increment_wraps_big_endian() {
        let mut all_ones = [0xFF; 16];
        increment(&mut all_ones);
        assert_eq!(all_ones, [0; 16]);
        let mut low_byte_full = [0; 16];
        low_byte_full[15] = 0xFF;
        increment(&mut low_byte_full);
        assert_eq!(low_byte_full[14..], [1, 0]);
    }
}
