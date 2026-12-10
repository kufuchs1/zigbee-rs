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

/// The lowest RSSI [`rail_lqi_from_rssi_dbm`] maps above LQI `0`.
pub const RAIL_RSSI_FLOOR_DBM: i8 = -99;

/// The RSSI at and above which [`rail_lqi_from_rssi_dbm`] reports LQI `255`.
pub const RAIL_RSSI_CEILING_DBM: i8 = -36;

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

/// The RSSI (dBm) an LQI of [`from_rssi_dbm`] stands for: the inverse of
/// that map, `-100 + round(lqi * 80 / 255)`, in `-100..=-20`.
///
/// Exact inside the window: two RSSI steps are at least three LQI steps
/// apart, so rounding recovers the RSSI the LQI came from
/// (`from_rssi_dbm(to_rssi_dbm(from_rssi_dbm(r))) == from_rssi_dbm(r)`).
#[inline]
#[must_use = "the RSSI is only computed"]
pub const fn to_rssi_dbm(lqi: u8) -> i8 {
    let above_floor = u16::from(lqi).strict_mul(WINDOW_DB).strict_add(127).strict_div(255);
    // At most 80 dB above the floor, so the sum stays in `-100..=-20`.
    i16::from(RSSI_FLOOR_DBM).strict_add_unsigned(above_floor).truncate()
}

/// The LQI RAIL's IEEE 802.15.4 conversion gives a frame received at
/// `rssi_dbm`: the scale `EmberZNet` reports (`incomingMessageHandler`'s
/// `lastHopLqi`, neighbour LQIs) on EFR32 Series 2.
///
/// The stock `EmberZNet` 9.1 image of the SONOFF Dongle-PMG24 registers this
/// map as its LQI conversion and feeds it the frame RSSI less the radio's
/// RSSI offsets (0 dB on that board): below
/// [`RAIL_RSSI_FLOOR_DBM`] the LQI is `0`, from [`RAIL_RSSI_CEILING_DBM`]
/// on `255`, and in between `(rssi + 100) * 4`, so 4 LQI steps per dB:
///
/// ```text
/// -100 dBm -> 0, -99 -> 4, -80 -> 80, -60 -> 160, -37 -> 252, -36 -> 255
/// ```
///
/// This stack's own LQI ([`from_rssi_dbm`]) stays what NWK link costs and
/// parent selection use; an `EmberZNet`-compatible host interface converts
/// with [`to_rail_scale`] so its users see the numbers they saw before.
#[inline]
#[must_use = "the LQI is only computed"]
pub const fn rail_lqi_from_rssi_dbm(rssi_dbm: i8) -> u8 {
    if rssi_dbm < RAIL_RSSI_FLOOR_DBM {
        0
    } else if rssi_dbm >= RAIL_RSSI_CEILING_DBM {
        u8::MAX
    } else {
        // 1..=63 dB above -100 dBm: at most 252.
        i16::from(rssi_dbm).strict_add(100).strict_mul(4).cast_unsigned().truncate()
    }
}

/// A stack LQI ([`from_rssi_dbm`]) on RAIL's scale
/// ([`rail_lqi_from_rssi_dbm`] of the RSSI it stands for).
///
/// Lossless: equal to the RAIL LQI of the frame's own RSSI for every RSSI,
/// since both maps saturate outside `-100..=-20` dBm on the same side and
/// [`to_rssi_dbm`] is exact inside it.
#[inline]
#[must_use = "the LQI is only computed"]
pub const fn to_rail_scale(lqi: u8) -> u8 { rail_lqi_from_rssi_dbm(to_rssi_dbm(lqi)) }

#[cfg(test)]
mod tests {
    use super::*;

    // ── RAIL / EmberZNet scale ───────────────────────────────────────

    #[test]
    fn rail_lqi_matches_the_stock_conversion() {
        // The stock image's map, value by value.
        for (rssi, lqi) in [
            (i8::MIN, 0),
            (-101, 0),
            (-100, 0),
            (-99, 4),
            (-90, 40),
            (-80, 80),
            (-70, 120),
            (-60, 160),
            (-50, 200),
            (-38, 248),
            (-37, 252),
            (-36, 255),
            (-20, 255),
            (0, 255),
            (i8::MAX, 255),
        ] {
            assert_eq!(rail_lqi_from_rssi_dbm(rssi), lqi, "{rssi} dBm");
        }
        for rssi in RAIL_RSSI_FLOOR_DBM..RAIL_RSSI_CEILING_DBM {
            let expected = (i32::from(rssi) + 100_i32) * 4_i32;
            assert_eq!(i32::from(rail_lqi_from_rssi_dbm(rssi)), expected, "{rssi} dBm");
        }
    }

    #[test]
    fn to_rssi_dbm_inverts_the_stack_lqi() {
        for rssi in RSSI_FLOOR_DBM..=RSSI_CEILING_DBM {
            assert_eq!(to_rssi_dbm(from_rssi_dbm(rssi)), rssi, "{rssi} dBm");
        }
        assert_eq!(to_rssi_dbm(0), RSSI_FLOOR_DBM);
        assert_eq!(to_rssi_dbm(u8::MAX), RSSI_CEILING_DBM);
        let mut previous = to_rssi_dbm(0);
        for lqi in 1..=u8::MAX {
            let rssi = to_rssi_dbm(lqi);
            assert!(rssi >= previous, "lqi {lqi} -> {rssi} dBm, below {previous}");
            previous = rssi;
        }
    }

    #[test]
    fn rail_lqi_of_the_stack_lqi_is_lossless() {
        for rssi in i8::MIN..=i8::MAX {
            assert_eq!(to_rail_scale(from_rssi_dbm(rssi)), rail_lqi_from_rssi_dbm(rssi), "{rssi} dBm");
        }
    }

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
