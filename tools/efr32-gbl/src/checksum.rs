//! The CRC of the GBL end record.

/// The reflected IEEE 802.3 polynomial.
const POLYNOMIAL: u32 = 0xEDB8_8320;

/// CRC-32 (IEEE 802.3, reflected, init and xorout `0xFFFF_FFFF`), as zlib's
/// `crc32`.
#[inline]
#[must_use = "it only computes the CRC"]
pub fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(u32::MAX, |crc, &byte| {
        (0..8_u8).fold(crc ^ u32::from(byte), |bits, _bit| (bits >> 1_u32) ^ (POLYNOMIAL & (bits & 1).wrapping_neg()))
    })
}

#[cfg(test)]
mod tests {
    use super::crc32;
    use crate::startup::CRC32_RESIDUE;

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn a_block_ending_in_its_crc_gives_the_bootloader_residue() {
        // GSDK `btl_crc32.h` `BTL_CRC32_END` is 0xDEBB20E3 before the final
        // XOR: the bootloader's check of the GBL end record and of a CRC-32
        // application signature.
        let mut block = b"123456789".to_vec();
        block.extend_from_slice(&crc32(b"123456789").to_le_bytes());
        assert_eq!(crc32(&block), !0xDEBB_20E3_u32);
        assert_eq!(crc32(&block), CRC32_RESIDUE);
    }
}
