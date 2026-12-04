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

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }
}
