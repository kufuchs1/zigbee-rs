//! GPD command identifiers handled here (GP spec Table 49; values from
//! `gecko_sdk` `app/zcl/green-power.xml`, enum `GpGpdf`).

/// Off.
pub const OFF: u8 = 0x20;
/// On.
pub const ON: u8 = 0x21;
/// Toggle.
pub const TOGGLE: u8 = 0x22;
/// Release.
pub const RELEASE: u8 = 0x23;
/// Move Up.
pub const MOVE_UP: u8 = 0x30;
/// Move Down.
pub const MOVE_DOWN: u8 = 0x31;
/// Step Up.
pub const STEP_UP: u8 = 0x32;
/// Step Down.
pub const STEP_DOWN: u8 = 0x33;
/// Level Control/Stop.
pub const LEVEL_CONTROL_STOP: u8 = 0x34;
/// Move Up (with On/Off).
pub const MOVE_UP_WITH_ON_OFF: u8 = 0x35;
/// Move Down (with On/Off).
pub const MOVE_DOWN_WITH_ON_OFF: u8 = 0x36;
/// Step Up (with On/Off).
pub const STEP_UP_WITH_ON_OFF: u8 = 0x37;
/// Step Down (with On/Off).
pub const STEP_DOWN_WITH_ON_OFF: u8 = 0x38;
