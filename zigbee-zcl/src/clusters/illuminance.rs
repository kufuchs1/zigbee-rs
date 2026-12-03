//! Illuminance Measurement cluster (0x0400).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole, register},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs — MeasuredValue = 10000 × log10(lux) + 1.
pub const ATTR_MEASURED_VALUE: AttributeId = AttributeId(0x0000);
pub const ATTR_MIN_MEASURED_VALUE: AttributeId = AttributeId(0x0001);
pub const ATTR_MAX_MEASURED_VALUE: AttributeId = AttributeId(0x0002);
pub const ATTR_TOLERANCE: AttributeId = AttributeId(0x0003);
pub const ATTR_LIGHT_SENSOR_TYPE: AttributeId = AttributeId(0x0004);

/// `MeasuredValue` meaning "too low to be measured" (ZCL §4.2.2.2.1).
pub const MEASURED_VALUE_TOO_LOW: u16 = 0x0000;
/// Largest valid `MeasuredValue`; 0xFFFF means "invalid".
pub const MEASURED_VALUE_MAX: u16 = 0xFFFE;

/// Illuminance Measurement cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `illuminance::IlluminanceCluster`; the rename of the cluster servers belongs to the \
              integration step"
)]
pub struct IlluminanceCluster {
    /// The cluster's attributes.
    store: AttributeStore<8>,
}

impl IlluminanceCluster {
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(min: u16, max: u16) -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_MEASURED_VALUE,
                ZclDataType::U16,
                AttributeAccess::Reportable,
                "MeasuredValue",
            ),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_MIN_MEASURED_VALUE,
                ZclDataType::U16,
                AttributeAccess::ReadOnly,
                "MinMeasuredValue",
            ),
            ZclValue::U16(min),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_MAX_MEASURED_VALUE,
                ZclDataType::U16,
                AttributeAccess::ReadOnly,
                "MaxMeasuredValue",
            ),
            ZclValue::U16(max),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_TOLERANCE, ZclDataType::U16, AttributeAccess::ReadOnly, "Tolerance"),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_LIGHT_SENSOR_TYPE,
                ZclDataType::Enum8,
                AttributeAccess::ReadOnly,
                "LightSensorType",
            ),
            ZclValue::Enum8(0xFF), // Unknown
        );
        Self { store }
    }

    /// Update the measured illuminance (in 10000 × log10(lux) + 1 units).
    /// See [`measured_value_from_centi_lux`] for the encoding.
    #[inline]
    pub fn set_illuminance(&mut self, value: u16) { self.store.update(ATTR_MEASURED_VALUE, ZclValue::U16(value)); }
}

impl Cluster for IlluminanceCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::ILLUMINANCE }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, _cmd_id: CommandId, _payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        Err(ZclStatus::UnsupClusterCommand)
    }

    #[inline]
    fn handle_command_from(
        &mut self,
        _src_ieee: Option<u64>,
        cmd_id: CommandId,
        payload: &[u8],
    ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        self.handle_command(cmd_id, payload)
    }

    #[inline]
    fn received_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    /// No writable attributes: `MeasuredValue` is a live sensor reading fed
    /// by the driver, and the remaining attributes are fixed physical-range
    /// configuration supplied at construction.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {}
}

/// Encodes an illuminance given in centi-lux (hundredths of a lux) as the
/// ZCL `MeasuredValue`, `10000 x log10(lux) + 1`, rounded to the nearest
/// step.
///
/// Uses an integer binary-logarithm (16 fractional bits, repeated
/// squaring) so it needs neither floating point nor `libm`. The result is
/// within one step of the exact value across the whole `u32` input range.
/// Zero lux encodes as [`MEASURED_VALUE_TOO_LOW`]; anything above zero but
/// below 1 lx clamps to 1 (the smallest representable illuminance), and
/// values beyond the encodable range clamp to [`MEASURED_VALUE_MAX`].
#[inline]
#[must_use = "the value is only computed"]
pub fn measured_value_from_centi_lux(centi_lux: u32) -> u16 {
    // 10000 x log10(centi_lux) = log2 x 10000 x log10(2); 10000 x log10(2)
    // is 3010.299957, carried here as 3_010_299_957 / 1e6, and log2 is Q16.
    const FACTOR: u64 = 3_010_299_957;
    const DENOMINATOR: u64 = 0x1_0000 * 1_000_000;
    const HALF_DENOMINATOR: u64 = 0x8000 * 1_000_000;

    if centi_lux == 0 {
        return MEASURED_VALUE_TOO_LOW;
    }
    if centi_lux < 100 {
        return 1;
    }

    // log2(centi_lux) as Q16: integer part from the MSB position, fraction
    // from 16 rounds of squaring the normalised mantissa (Q1.31 in [1, 2)).
    let integer = centi_lux.ilog2();
    let mut mantissa = (u64::from(centi_lux) << 31_u32) >> integer;
    let mut fraction = 0_u32;
    for bit in (0_u32..16).rev() {
        // The mantissa stays below 2^32, so its square fits.
        mantissa = mantissa.wrapping_mul(mantissa) >> 31_u32;
        if mantissa >= 1_u64 << 32_u32 {
            fraction |= 1_u32 << bit;
            mantissa >>= 1_u32;
        }
    }
    let log2_q16 = u64::from((integer << 16_u32) | fraction);

    // log2_q16 stays below 2^21 and FACTOR below 2^32, so neither the product
    // nor the rounding overflows.
    let scaled = log2_q16.wrapping_mul(FACTOR).wrapping_add(HALF_DENOMINATOR).div_euclid(DENOMINATOR);
    // lux = centi_lux / 100 subtracts 20000; the encoding adds 1.
    let value = scaled.saturating_sub(19_999);
    u16::try_from(value).unwrap_or(u16::MAX).clamp(1, MEASURED_VALUE_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn centi_lux_encoding_matches_exact_log10() {
        // Expected values: round(10000 * log10(centi_lux / 100) + 1),
        // computed with double-precision log10.
        const CASES: &[(u32, u16)] = &[
            (100, 1),
            (101, 44),
            (150, 1_762),
            (250, 3_980),
            (1_000, 10_001),
            (10_000, 20_001),
            (12_345, 20_916),
            (50_000, 26_991),
            (100_000, 30_001),
            (1_000_000, 40_001),
            (7_777_777, 48_910),
            (36_000_000, 55_564),
        ];
        for &(centi_lux, expected) in CASES {
            let encoded = measured_value_from_centi_lux(centi_lux);
            assert!(encoded.abs_diff(expected) <= 1, "{centi_lux} cLx encoded as {encoded}, expected {expected}");
        }
    }

    #[test]
    fn decades_encode_exactly() {
        assert_eq!(measured_value_from_centi_lux(100), 1);
        assert_eq!(measured_value_from_centi_lux(1_000), 10_001);
        assert_eq!(measured_value_from_centi_lux(10_000), 20_001);
        assert_eq!(measured_value_from_centi_lux(100_000), 30_001);
        assert_eq!(measured_value_from_centi_lux(1_000_000), 40_001);
        assert_eq!(measured_value_from_centi_lux(10_000_000), 50_001);
    }

    #[test]
    fn out_of_range_inputs_clamp() {
        assert_eq!(measured_value_from_centi_lux(0), MEASURED_VALUE_TOO_LOW);
        assert_eq!(measured_value_from_centi_lux(1), 1);
        assert_eq!(measured_value_from_centi_lux(99), 1);
        assert_eq!(measured_value_from_centi_lux(400_000_000), 0xFFFE);
        assert_eq!(measured_value_from_centi_lux(u32::MAX), MEASURED_VALUE_MAX);
    }

    #[test]
    fn encoding_is_monotonic() {
        let mut previous = 0;
        let mut centi_lux = 1_u32;
        while centi_lux < u32::MAX.div_euclid(2) {
            let encoded = measured_value_from_centi_lux(centi_lux);
            assert!(encoded >= previous, "not monotonic at {centi_lux}");
            previous = encoded;
            centi_lux = centi_lux.saturating_add(centi_lux.div_euclid(7)).saturating_add(1);
        }
    }
}
