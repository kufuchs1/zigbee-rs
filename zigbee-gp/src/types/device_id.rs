//! GPD device identifiers (GP spec Table 51).

/// Simple generic 1-state switch.
pub const SIMPLE_GENERIC_1_STATE_SWITCH: u8 = 0x00;
/// On/off switch.
pub const ON_OFF_SWITCH: u8 = 0x02;
/// Level control switch.
pub const LEVEL_CONTROL_SWITCH: u8 = 0x03;
/// Simple sensor.
pub const SIMPLE_SENSOR: u8 = 0x04;
/// Temperature sensor.
pub const TEMPERATURE_SENSOR: u8 = 0x30;
/// Indoor environment sensor (temperature + humidity …).
pub const INDOOR_ENVIRONMENT_SENSOR: u8 = 0x33;
/// Manufacturer specific / undefined.
pub const MANUFACTURER_SPECIFIC: u8 = 0xFE;
