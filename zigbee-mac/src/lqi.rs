//! Link Quality Indicator normalisation.
//!
//! Every LQI that reaches the stack — [`PhyRxFrame::lqi`](crate::PhyRxFrame),
//! [`PanDescriptor::lqi`](crate::primitives::PanDescriptor) and the
//! `McpsDataIndication`/MLME indications — is defined to be an **IEEE
//! 802.15.4 LQI in `0..=255`**, where larger is better. NWK link cost
//! (R22 §3.6.3.1) and rejoin parent selection (R22 §3.6.1.4.2) are calibrated
//! against that scale, so a backend that reports a raw hardware value on a
//! different scale silently biases routing and parent choice.
//!
//! Backends whose hardware reports something else convert here, exactly once,
//! at the point where the value enters the stack.
//!
//! The conversion that lives here, [`from_rssi_dbm`], is the RSSI-derived
//! estimate used by backends whose radios expose no IEEE-normalized quality
//! byte at all (the EFR32 Series 2). A raw modem value on an undocumented
//! scale is *not* an acceptable substitute and must never reach the stack.
//! (Upstream's Nordic conversion, `nrf_from_hardware`, is in this file at
//! commit `09c8223`.)

/// Lowest RSSI still distinguished by [`from_rssi_dbm`]; anything at or below
/// this maps to LQI `0`.
pub const RSSI_FLOOR_DBM: i8 = -100;

/// Highest RSSI still distinguished by [`from_rssi_dbm`]; anything at or above
/// this maps to LQI `255`.
pub const RSSI_CEILING_DBM: i8 = -20;

/// Width of the window from [`RSSI_FLOOR_DBM`] to [`RSSI_CEILING_DBM`] in dB.
const WINDOW_DB: u16 = RSSI_CEILING_DBM.abs_diff(RSSI_FLOOR_DBM).widen();

/// Derive an IEEE 802.15.4 LQI in `0..=255` from a received-signal strength in
/// dBm.
///
/// # Why RSSI at all
///
/// R22 §3.6.3.1 leaves the LQI computation implementation-defined: a radio may
/// derive it from signal strength, from a chip-correlation/SNR estimate, or
/// from both. Backends whose hardware exposes no IEEE-normalized correlation
/// value (the EFR32 Series 2) use signal strength, which is
/// the only calibrated, documented per-frame quality metric those radios
/// report.
///
/// # Policy
///
/// This is *this stack's* initial LQI estimate policy, not a hardware-derived
/// curve: RSSI is clamped to the window from [`RSSI_FLOOR_DBM`] to
/// [`RSSI_CEILING_DBM`] and mapped linearly onto `0..=255`.
///
/// ```text
/// LQI = (clamp(rssi, -100, -20) + 100) * 255 / 80
/// ```
///
/// The endpoints are conventional: roughly the 802.15.4 receiver sensitivity
/// floor, and a level well above which no additional link margin is useful.
/// The mapping is monotonic and saturating, so it never inverts the ordering
/// of two links and never produces an out-of-range LQI.
///
/// # Calibration gate
///
/// The linear curve is deliberately the behaviour this repository already
/// shipped for EFR32/EFR32S2/PHY6222; it is centralised here rather than
/// re-tuned, because changing the curve changes NWK link cost thresholds and
/// R22 parent selection on every affected backend. Real per-radio calibration
/// — measuring PER against RSSI on hardware and fitting the LQI bands so that
/// link cost 1..7 lands where the radio's actual packet delivery does — is
/// still outstanding and must be done per backend before these numbers can be
/// called production-accurate. Do not substitute a different curve without
/// that hardware evidence.
#[inline]
#[must_use = "the LQI is only computed"]
pub const fn from_rssi_dbm(rssi_dbm: i8) -> u8 {
    // 0..=80 dB above the floor, scaled onto 0..=255 (rounded down), so the
    // quotient always fits a byte.
    let above_floor: u16 = rssi_dbm.clamp(RSSI_FLOOR_DBM, RSSI_CEILING_DBM).abs_diff(RSSI_FLOOR_DBM).widen();
    above_floor.strict_mul(255).strict_div(WINDOW_DB).truncate()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── from_rssi_dbm ────────────────────────────────────────────────

    #[test]
    fn rssi_mapping_hits_both_endpoints() {
        assert_eq!(from_rssi_dbm(RSSI_FLOOR_DBM), 0);
        assert_eq!(from_rssi_dbm(RSSI_CEILING_DBM), 255);
    }

    #[test]
    fn rssi_mapping_saturates_outside_the_calibrated_window() {
        // Below the floor is still "no usable signal", not a wrapped value.
        assert_eq!(from_rssi_dbm(i8::MIN), from_rssi_dbm(RSSI_FLOOR_DBM));
        assert_eq!(from_rssi_dbm(-128), 0);
        assert_eq!(from_rssi_dbm(-101), 0);
        // Above the ceiling adds no further link margin.
        assert_eq!(from_rssi_dbm(-19), 255);
        assert_eq!(from_rssi_dbm(0), 255);
        assert_eq!(from_rssi_dbm(i8::MAX), 255);
    }

    #[test]
    fn rssi_mapping_is_monotonic_over_the_whole_i8_range() {
        let mut previous = 0_u8;
        for raw in i8::MIN..=i8::MAX {
            let normalized = from_rssi_dbm(raw);
            assert!(normalized >= previous, "rssi {raw} dBm produced {normalized}, below the previous {previous}");
            previous = normalized;
        }
        assert_eq!(previous, 255);
    }

    #[test]
    fn rssi_mapping_is_strictly_increasing_inside_the_window() {
        let mut previous = from_rssi_dbm(RSSI_FLOOR_DBM);
        for raw in (RSSI_FLOOR_DBM + 1)..=RSSI_CEILING_DBM {
            let normalized = from_rssi_dbm(raw);
            assert!(normalized > previous, "rssi {raw} dBm did not improve on {previous}");
            previous = normalized;
        }
    }

    /// The mapping this repository already shipped for EFR32/EFR32S2/PHY6222,
    /// reproduced here so centralising it stays provably behaviour-preserving.
    #[test]
    fn rssi_mapping_matches_the_previous_per_backend_formula() {
        for raw in i8::MIN..=i8::MAX {
            let clamped = i16::from(raw).clamp(-100, -20);
            let expected: u8 = clamped.strict_add(100).cast_unsigned().strict_mul(255).strict_div(80).truncate();
            assert_eq!(from_rssi_dbm(raw), expected, "mismatch at {raw} dBm");
        }
    }

    #[test]
    fn rssi_mapping_is_usable_in_const_context() {
        const STRONG: u8 = from_rssi_dbm(-30);
        const WEAK: u8 = from_rssi_dbm(-95);
        const { assert!(STRONG > WEAK) };
    }
}
