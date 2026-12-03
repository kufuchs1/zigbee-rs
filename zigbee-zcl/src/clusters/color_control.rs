//! Color Control cluster (0x0300).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
    transition::TransitionManager,
};

// Attribute IDs
pub const ATTR_CURRENT_HUE: AttributeId = AttributeId(0x0000);
pub const ATTR_CURRENT_SATURATION: AttributeId = AttributeId(0x0001);
pub const ATTR_REMAINING_TIME: AttributeId = AttributeId(0x0002);
pub const ATTR_CURRENT_X: AttributeId = AttributeId(0x0003);
pub const ATTR_CURRENT_Y: AttributeId = AttributeId(0x0004);
pub const ATTR_COLOR_TEMPERATURE_MIREDS: AttributeId = AttributeId(0x0007);
pub const ATTR_COLOR_MODE: AttributeId = AttributeId(0x0008);
pub const ATTR_OPTIONS: AttributeId = AttributeId(0x000F);
pub const ATTR_ENHANCED_CURRENT_HUE: AttributeId = AttributeId(0x4000);
pub const ATTR_ENHANCED_COLOR_MODE: AttributeId = AttributeId(0x4001);
pub const ATTR_COLOR_LOOP_ACTIVE: AttributeId = AttributeId(0x4002);
pub const ATTR_COLOR_LOOP_DIRECTION: AttributeId = AttributeId(0x4003);
pub const ATTR_COLOR_LOOP_TIME: AttributeId = AttributeId(0x4004);
pub const ATTR_COLOR_CAPABILITIES: AttributeId = AttributeId(0x400A);
pub const ATTR_COLOR_TEMP_PHYSICAL_MIN: AttributeId = AttributeId(0x400B);
pub const ATTR_COLOR_TEMP_PHYSICAL_MAX: AttributeId = AttributeId(0x400C);

// Command IDs
pub const CMD_MOVE_TO_HUE: CommandId = CommandId(0x00);
pub const CMD_MOVE_HUE: CommandId = CommandId(0x01);
pub const CMD_STEP_HUE: CommandId = CommandId(0x02);
pub const CMD_MOVE_TO_SATURATION: CommandId = CommandId(0x03);
pub const CMD_MOVE_SATURATION: CommandId = CommandId(0x04);
pub const CMD_STEP_SATURATION: CommandId = CommandId(0x05);
pub const CMD_MOVE_TO_HUE_AND_SATURATION: CommandId = CommandId(0x06);
pub const CMD_MOVE_TO_COLOR: CommandId = CommandId(0x07);
pub const CMD_MOVE_COLOR: CommandId = CommandId(0x08);
pub const CMD_STEP_COLOR: CommandId = CommandId(0x09);
pub const CMD_MOVE_TO_COLOR_TEMPERATURE: CommandId = CommandId(0x0A);
pub const CMD_ENHANCED_MOVE_TO_HUE: CommandId = CommandId(0x40);
pub const CMD_ENHANCED_MOVE_HUE: CommandId = CommandId(0x41);
pub const CMD_ENHANCED_STEP_HUE: CommandId = CommandId(0x42);
pub const CMD_ENHANCED_MOVE_TO_HUE_AND_SATURATION: CommandId = CommandId(0x43);
pub const CMD_COLOR_LOOP_SET: CommandId = CommandId(0x44);
pub const CMD_STOP_MOVE_STEP: CommandId = CommandId(0x47);
pub const CMD_MOVE_COLOR_TEMPERATURE: CommandId = CommandId(0x4B);
pub const CMD_STEP_COLOR_TEMPERATURE: CommandId = CommandId(0x4C);

/// Color mode values.
pub const COLOR_MODE_HUE_SAT: u8 = 0x00;
pub const COLOR_MODE_XY: u8 = 0x01;
pub const COLOR_MODE_TEMPERATURE: u8 = 0x02;

/// `EnhancedColorMode` value: enhanced hue and saturation.
const ENHANCED_COLOR_MODE_ENHANCED_HUE_SAT: u8 = 0x03;

/// Seconds a Move Color runs for at its rate.
const MOVE_COLOR_SECS: i32 = 25;
/// Deciseconds a Move Color runs for at its rate: [`MOVE_COLOR_SECS`].
const MOVE_COLOR_TIME_DS: u16 = 250;

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 16] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_CURRENT_HUE,
            ZclDataType::U8,
            AttributeAccess::Reportable,
            "CurrentHue",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_CURRENT_SATURATION,
            ZclDataType::U8,
            AttributeAccess::Reportable,
            "CurrentSaturation",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_REMAINING_TIME,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "RemainingTime",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_CURRENT_X, ZclDataType::U16, AttributeAccess::Reportable, "CurrentX"),
        value:      ZclValue::U16(0x616B), // Default per spec
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_CURRENT_Y, ZclDataType::U16, AttributeAccess::Reportable, "CurrentY"),
        value:      ZclValue::U16(0x607D), // Default per spec
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_COLOR_TEMPERATURE_MIREDS,
            ZclDataType::U16,
            AttributeAccess::Reportable,
            "ColorTemperatureMireds",
        ),
        value:      ZclValue::U16(250),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_COLOR_MODE,
            ZclDataType::Enum8,
            AttributeAccess::ReadOnly,
            "ColorMode",
        ),
        value:      ZclValue::Enum8(COLOR_MODE_XY),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_OPTIONS, ZclDataType::Bitmap8, AttributeAccess::ReadWrite, "Options"),
        value:      ZclValue::Bitmap8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ENHANCED_CURRENT_HUE,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "EnhancedCurrentHue",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ENHANCED_COLOR_MODE,
            ZclDataType::Enum8,
            AttributeAccess::ReadOnly,
            "EnhancedColorMode",
        ),
        value:      ZclValue::Enum8(COLOR_MODE_XY),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_COLOR_LOOP_ACTIVE,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "ColorLoopActive",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_COLOR_LOOP_DIRECTION,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "ColorLoopDirection",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_COLOR_LOOP_TIME,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ColorLoopTime",
        ),
        value:      ZclValue::U16(25),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_COLOR_CAPABILITIES,
            ZclDataType::Bitmap16,
            AttributeAccess::ReadOnly,
            "ColorCapabilities",
        ),
        value:      ZclValue::Bitmap16(0x001F), // All capabilities
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_COLOR_TEMP_PHYSICAL_MIN,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ColorTempPhysicalMinMireds",
        ),
        value:      ZclValue::U16(153), // ~6500K
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_COLOR_TEMP_PHYSICAL_MAX,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ColorTempPhysicalMaxMireds",
        ),
        value:      ZclValue::U16(500), // ~2000K
    },
];

/// Color Control cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::color_control::ColorControlCluster`); the rename belongs to the \
              integration step"
)]
#[expect(
    clippy::partial_pub_fields,
    reason = "`transitions` is public like `LevelControlCluster::transitions`, which zigbee-runtime reads; accessors \
              for both belong to the integration step"
)]
pub struct ColorControlCluster {
    /// The cluster's attributes.
    store:           AttributeStore<20>,
    /// The running transitions, by attribute identifier.
    pub transitions: TransitionManager<4>,
}

impl Default for ColorControlCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl ColorControlCluster {
    /// Color Loop Set: update flags(1) + action(1) + direction(1) +
    /// time(2) + start hue(2), which is not used.
    fn color_loop_set(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [update_flags, action, direction, time_lo, time_hi, _, _] = fields(payload)?;
        if update_flags & 0x01 != 0 {
            self.store.update(ATTR_COLOR_LOOP_ACTIVE, ZclValue::U8(u8::from(action > 0)));
        }
        if update_flags & 0x02 != 0 {
            self.store.update(ATTR_COLOR_LOOP_DIRECTION, ZclValue::U8(direction));
        }
        if update_flags & 0x04 != 0 {
            self.store.update(ATTR_COLOR_LOOP_TIME, ZclValue::U16(u16::from_le_bytes([time_lo, time_hi])));
        }
        Ok(())
    }

    /// Enhanced Move Hue: move mode(1) (0 stop, 1 up, 3 down) + rate(2).
    fn enhanced_move_hue(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [mode, rate_lo, rate_hi] = fields(payload)?;
        let rate = u16::from_le_bytes([rate_lo, rate_hi]);
        self.store.update(ATTR_ENHANCED_COLOR_MODE, ZclValue::Enum8(ENHANCED_COLOR_MODE_ENHANCED_HUE_SAT));
        if mode == 0 {
            self.transitions.stop(ATTR_ENHANCED_CURRENT_HUE.0);
        } else {
            let current = self.get_u16_attr(ATTR_ENHANCED_CURRENT_HUE);
            let target: u16 = if mode == 1 { 0xFFFE } else { 0 };
            let time_ds = move_time_ds(u32::from(target.abs_diff(current)), u32::from(rate));
            self.transitions.start(ATTR_ENHANCED_CURRENT_HUE.0, i32::from(current), i32::from(target), time_ds);
        }
        Ok(())
    }

    /// Enhanced Move to Hue: enhanced hue(2) + direction(1), which is not
    /// used, + transition time(2).
    fn enhanced_move_to_hue(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [hue_lo, hue_hi, _, time_lo, time_hi] = fields(payload)?;
        self.store.update(ATTR_ENHANCED_COLOR_MODE, ZclValue::Enum8(ENHANCED_COLOR_MODE_ENHANCED_HUE_SAT));
        self.move_u16(
            ATTR_ENHANCED_CURRENT_HUE,
            u16::from_le_bytes([hue_lo, hue_hi]),
            u16::from_le_bytes([time_lo, time_hi]),
        );
        Ok(())
    }

    /// Enhanced Move to Hue and Saturation: enhanced hue(2) +
    /// saturation(1) + transition time(2). An immediate move leaves running
    /// transitions alone.
    fn enhanced_move_to_hue_and_saturation(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [hue_lo, hue_hi, sat, time_lo, time_hi] = fields(payload)?;
        let hue = u16::from_le_bytes([hue_lo, hue_hi]);
        let transition = u16::from_le_bytes([time_lo, time_hi]);
        self.store.update(ATTR_ENHANCED_COLOR_MODE, ZclValue::Enum8(ENHANCED_COLOR_MODE_ENHANCED_HUE_SAT));
        if transition == 0 {
            self.store.update(ATTR_ENHANCED_CURRENT_HUE, ZclValue::U16(hue));
            self.store.update(ATTR_CURRENT_SATURATION, ZclValue::U8(sat));
        } else {
            let cur_hue = i32::from(self.get_u16_attr(ATTR_ENHANCED_CURRENT_HUE));
            let cur_sat = i32::from(self.get_u8_attr(ATTR_CURRENT_SATURATION));
            self.transitions.start(ATTR_ENHANCED_CURRENT_HUE.0, cur_hue, i32::from(hue), transition);
            self.transitions.start(ATTR_CURRENT_SATURATION.0, cur_sat, i32::from(sat), transition);
        }
        Ok(())
    }

    /// Enhanced Step Hue: step mode(1) (1 up, 3 down) + step size(2) +
    /// transition time(2).
    fn enhanced_step_hue(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [mode, step_lo, step_hi, time_lo, time_hi] = fields(payload)?;
        let step_size = u16::from_le_bytes([step_lo, step_hi]);
        let current = self.get_u16_attr(ATTR_ENHANCED_CURRENT_HUE);
        self.store.update(ATTR_ENHANCED_COLOR_MODE, ZclValue::Enum8(ENHANCED_COLOR_MODE_ENHANCED_HUE_SAT));
        let target = if mode == 1 { current.saturating_add(step_size) } else { current.saturating_sub(step_size) };
        self.move_u16(ATTR_ENHANCED_CURRENT_HUE, target, u16::from_le_bytes([time_lo, time_hi]));
        Ok(())
    }

    /// The value of the 16-bit attribute `attr`, 0 if it has another type.
    fn get_u16_attr(&self, attr: AttributeId) -> u16 {
        match self.store.get(attr) {
            Some(&ZclValue::U16(value)) => value,
            _ => 0,
        }
    }

    /// The value of the 8-bit attribute `attr`, 0 if it has another type.
    fn get_u8_attr(&self, attr: AttributeId) -> u8 {
        match self.store.get(attr) {
            Some(&ZclValue::U8(value)) => value,
            _ => 0,
        }
    }

    /// Move Color: rate X(2) + rate Y(2), signed units per second. The move
    /// runs for [`MOVE_COLOR_TIME_DS`] towards the target it reaches then.
    fn move_color(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [x_lo, x_hi, y_lo, y_hi] = fields(payload)?;
        let rate_x = i16::from_le_bytes([x_lo, x_hi]);
        let rate_y = i16::from_le_bytes([y_lo, y_hi]);
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_XY));
        // Continuous move: calculate target based on rate direction
        if rate_x == 0 && rate_y == 0 {
            self.transitions.stop(ATTR_CURRENT_X.0);
            self.transitions.stop(ATTR_CURRENT_Y.0);
        } else {
            let cur_x = i32::from(self.get_u16_attr(ATTR_CURRENT_X));
            let cur_y = i32::from(self.get_u16_attr(ATTR_CURRENT_Y));
            let target_x = clamp_u16(cur_x.saturating_add(i32::from(rate_x).saturating_mul(MOVE_COLOR_SECS)), 0xFEFF);
            let target_y = clamp_u16(cur_y.saturating_add(i32::from(rate_y).saturating_mul(MOVE_COLOR_SECS)), 0xFEFF);
            self.transitions.start(ATTR_CURRENT_X.0, cur_x, i32::from(target_x), MOVE_COLOR_TIME_DS);
            self.transitions.start(ATTR_CURRENT_Y.0, cur_y, i32::from(target_y), MOVE_COLOR_TIME_DS);
        }
        Ok(())
    }

    /// Move Color Temperature: move mode(1) (1 up, 3 down, else stop) +
    /// rate(2) + minimum(2) + maximum(2) mireds, 0 for the physical limit.
    fn move_color_temperature(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [move_mode, rate_lo, rate_hi, min_lo, min_hi, max_lo, max_hi] = fields(payload)?;
        let rate = u32::from(u16::from_le_bytes([rate_lo, rate_hi]));
        let min_ct = u16::from_le_bytes([min_lo, min_hi]);
        let max_ct = u16::from_le_bytes([max_lo, max_hi]);
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_TEMPERATURE));
        let current = self.get_u16_attr(ATTR_COLOR_TEMPERATURE_MIREDS);
        // A limit on the far side of the current value is reached in 1 ds.
        let (target, distance) = match move_mode {
            0x01 => {
                let up = if max_ct > 0 { max_ct } else { 0xFEFF };
                (up, up.saturating_sub(current))
            },
            0x03 => (min_ct, current.saturating_sub(min_ct)),
            _ => {
                self.transitions.stop(ATTR_COLOR_TEMPERATURE_MIREDS.0);
                return Ok(());
            },
        };
        let time_ds = move_time_ds(u32::from(distance), rate);
        self.transitions.start(ATTR_COLOR_TEMPERATURE_MIREDS.0, i32::from(current), i32::from(target), time_ds);
        Ok(())
    }

    /// Move Hue: move mode(1) (0 stop, 1 up, 3 down) + rate(1).
    fn move_hue(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [mode, rate] = fields(payload)?;
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_HUE_SAT));
        self.move_u8_at_rate(ATTR_CURRENT_HUE, mode, rate);
        Ok(())
    }

    /// Move Saturation: move mode(1) (0 stop, 1 up, 3 down) + rate(1).
    fn move_saturation(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [mode, rate] = fields(payload)?;
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_HUE_SAT));
        self.move_u8_at_rate(ATTR_CURRENT_SATURATION, mode, rate);
        Ok(())
    }

    /// Move to Color: X(2) + Y(2) + transition time(2).
    fn move_to_color(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [x_lo, x_hi, y_lo, y_hi, time_lo, time_hi] = fields(payload)?;
        let transition = u16::from_le_bytes([time_lo, time_hi]);
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_XY));
        self.move_u16(ATTR_CURRENT_X, u16::from_le_bytes([x_lo, x_hi]), transition);
        self.move_u16(ATTR_CURRENT_Y, u16::from_le_bytes([y_lo, y_hi]), transition);
        Ok(())
    }

    /// Move to Color Temperature: mireds(2) + transition time(2), which is
    /// not used: the move is immediate.
    fn move_to_color_temperature(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [mireds_lo, mireds_hi, _, _] = fields(payload)?;
        self.store.update(ATTR_COLOR_TEMPERATURE_MIREDS, ZclValue::U16(u16::from_le_bytes([mireds_lo, mireds_hi])));
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_TEMPERATURE));
        Ok(())
    }

    /// Move to Hue: hue(1) + direction(1), which is not used, + transition
    /// time(2).
    fn move_to_hue(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [hue, _, time_lo, time_hi] = fields(payload)?;
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_HUE_SAT));
        self.move_u8(ATTR_CURRENT_HUE, hue, u16::from_le_bytes([time_lo, time_hi]));
        Ok(())
    }

    /// Move to Hue and Saturation: hue(1) + saturation(1) + transition
    /// time(2).
    fn move_to_hue_and_saturation(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [hue, sat, time_lo, time_hi] = fields(payload)?;
        let transition = u16::from_le_bytes([time_lo, time_hi]);
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_HUE_SAT));
        self.move_u8(ATTR_CURRENT_HUE, hue, transition);
        self.move_u8(ATTR_CURRENT_SATURATION, sat, transition);
        Ok(())
    }

    /// Move to Saturation: saturation(1) + transition time(2).
    fn move_to_saturation(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [sat, time_lo, time_hi] = fields(payload)?;
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_HUE_SAT));
        self.move_u8(ATTR_CURRENT_SATURATION, sat, u16::from_le_bytes([time_lo, time_hi]));
        Ok(())
    }

    /// Set the 16-bit attribute `id` to `target` at once (`time_ds` 0,
    /// which stops its transition) or start a transition to it over
    /// `time_ds` deciseconds.
    fn move_u16(&mut self, id: AttributeId, target: u16, time_ds: u16) {
        if time_ds == 0 {
            self.store.update(id, ZclValue::U16(target));
            self.transitions.stop(id.0);
        } else {
            let current = i32::from(self.get_u16_attr(id));
            self.transitions.start(id.0, current, i32::from(target), time_ds);
        }
    }

    /// Set the 8-bit attribute `id` to `target` at once (`time_ds` 0, which
    /// stops its transition) or start a transition to it over `time_ds`
    /// deciseconds.
    fn move_u8(&mut self, id: AttributeId, target: u8, time_ds: u16) {
        if time_ds == 0 {
            self.store.update(id, ZclValue::U8(target));
            self.transitions.stop(id.0);
        } else {
            let current = i32::from(self.get_u8_attr(id));
            self.transitions.start(id.0, current, i32::from(target), time_ds);
        }
    }

    /// Move the 8-bit attribute `id` up to 254 (`mode` 1) or down to 0 at
    /// `rate` units per second, or stop it (`mode` 0).
    fn move_u8_at_rate(&mut self, id: AttributeId, mode: u8, rate: u8) {
        if mode == 0 {
            self.transitions.stop(id.0);
        } else {
            let current = self.get_u8_attr(id);
            let target: u8 = if mode == 1 { 254 } else { 0 };
            let time_ds = move_time_ds(u32::from(target.abs_diff(current)), u32::from(rate));
            self.transitions.start(id.0, i32::from(current), i32::from(target), time_ds);
        }
    }

    /// A cluster with every attribute at its default and no transition.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new() -> Self {
        Self { store: AttributeStore::from_array(ATTRIBUTES), transitions: TransitionManager::new() }
    }

    /// Step Color: step X(2) + step Y(2), signed, + transition time(2).
    fn step_color(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [x_lo, x_hi, y_lo, y_hi, time_lo, time_hi] = fields(payload)?;
        let step_x = i16::from_le_bytes([x_lo, x_hi]);
        let step_y = i16::from_le_bytes([y_lo, y_hi]);
        let transition = u16::from_le_bytes([time_lo, time_hi]);
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_XY));
        let target_x =
            clamp_u16(i32::from(self.get_u16_attr(ATTR_CURRENT_X)).saturating_add(i32::from(step_x)), 0xFEFF);
        let target_y =
            clamp_u16(i32::from(self.get_u16_attr(ATTR_CURRENT_Y)).saturating_add(i32::from(step_y)), 0xFEFF);
        self.move_u16(ATTR_CURRENT_X, target_x, transition);
        self.move_u16(ATTR_CURRENT_Y, target_y, transition);
        Ok(())
    }

    /// Step Color Temperature: step mode(1) (1 up, 3 down) + step size(2) +
    /// transition time(2) + minimum(2) + maximum(2) mireds, 0 for the
    /// physical limit. An immediate step leaves a running transition alone.
    fn step_color_temperature(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [step_mode, step_lo, step_hi, time_lo, time_hi, min_lo, min_hi, max_lo, max_hi] = fields(payload)?;
        let step_size = u16::from_le_bytes([step_lo, step_hi]);
        let transition = u16::from_le_bytes([time_lo, time_hi]);
        let min_ct = u16::from_le_bytes([min_lo, min_hi]);
        let max_ct = u16::from_le_bytes([max_lo, max_hi]);
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_TEMPERATURE));
        let current = self.get_u16_attr(ATTR_COLOR_TEMPERATURE_MIREDS);
        let target = match step_mode {
            0x01 => {
                let up = current.saturating_add(step_size).min(0xFEFF);
                if max_ct > 0 { up.min(max_ct) } else { up }
            },
            0x03 => {
                let down = current.saturating_sub(step_size);
                if min_ct > 0 { down.max(min_ct) } else { down }
            },
            _ => current,
        };
        if transition == 0 {
            self.store.update(ATTR_COLOR_TEMPERATURE_MIREDS, ZclValue::U16(target));
        } else {
            self.transitions.start(ATTR_COLOR_TEMPERATURE_MIREDS.0, i32::from(current), i32::from(target), transition);
        }
        Ok(())
    }

    /// Step Hue: step mode(1) (1 up, 3 down) + step size(1) + transition
    /// time(1).
    fn step_hue(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [mode, step_size, transition_time] = fields(payload)?;
        let current = self.get_u8_attr(ATTR_CURRENT_HUE);
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_HUE_SAT));
        let target =
            if mode == 1 { current.saturating_add(step_size).min(254) } else { current.saturating_sub(step_size) };
        self.move_u8(ATTR_CURRENT_HUE, target, u16::from(transition_time));
        Ok(())
    }

    /// Step Saturation: step mode(1) (1 up, 3 down) + step size(1) +
    /// transition time(1).
    fn step_saturation(&mut self, payload: &[u8]) -> Result<(), ZclStatus> {
        let [mode, step_size, transition_time] = fields(payload)?;
        let current = self.get_u8_attr(ATTR_CURRENT_SATURATION);
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_HUE_SAT));
        let target =
            if mode == 1 { current.saturating_add(step_size).min(254) } else { current.saturating_sub(step_size) };
        self.move_u8(ATTR_CURRENT_SATURATION, target, u16::from(transition_time));
        Ok(())
    }

    /// Advance all active transitions by `elapsed_ds` deciseconds.
    #[inline]
    pub fn tick(&mut self, elapsed_ds: u16) {
        let updates = self.transitions.tick(elapsed_ds);
        for &(attr_id, value) in &updates {
            match AttributeId(attr_id) {
                ATTR_CURRENT_HUE => self.store.update(ATTR_CURRENT_HUE, ZclValue::U8(clamp_u8(value, 254))),
                ATTR_CURRENT_SATURATION => {
                    self.store.update(ATTR_CURRENT_SATURATION, ZclValue::U8(clamp_u8(value, 254)));
                },
                ATTR_CURRENT_X => self.store.update(ATTR_CURRENT_X, ZclValue::U16(clamp_u16(value, 0xFEFF))),
                ATTR_CURRENT_Y => self.store.update(ATTR_CURRENT_Y, ZclValue::U16(clamp_u16(value, 0xFEFF))),
                ATTR_ENHANCED_CURRENT_HUE => {
                    self.store.update(ATTR_ENHANCED_CURRENT_HUE, ZclValue::U16(clamp_u16(value, 0xFFFF)));
                },
                _ => {},
            }
        }
        let remaining = self.transitions.max_remaining_ds();
        self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(remaining));

        // Color loop engine: cycle enhanced hue when active
        let loop_active = self.get_u8_attr(ATTR_COLOR_LOOP_ACTIVE);
        if loop_active != 0 {
            let loop_time = self.get_u16_attr(ATTR_COLOR_LOOP_TIME);
            let direction = self.get_u8_attr(ATTR_COLOR_LOOP_DIRECTION);
            if loop_time > 0 {
                let current = self.get_u16_attr(ATTR_ENHANCED_CURRENT_HUE);
                // loop_time is in seconds; elapsed_ds is in 1/10th seconds
                // Full hue cycle (0..65535) in loop_time seconds
                // Step per tick = 65536 / (loop_time * 10 / elapsed_ds)
                let steps_per_cycle = u32::from(loop_time).saturating_mul(10);
                let full_step =
                    u32::from(elapsed_ds).saturating_mul(0x1_0000).checked_div(steps_per_cycle).unwrap_or(1);
                // The hue wraps around, so only the low 16 bits of the step
                // count.
                let [step_lo, step_hi, _, _] = full_step.to_le_bytes();
                let hue_step = u16::from_le_bytes([step_lo, step_hi]);
                let new_hue = if direction == 0x01 {
                    // Increment
                    current.wrapping_add(hue_step)
                } else {
                    // Decrement
                    current.wrapping_sub(hue_step)
                };
                self.store.update(ATTR_ENHANCED_CURRENT_HUE, ZclValue::U16(new_hue));
                // Update 8-bit hue too (high byte of enhanced)
                let [hue_high, _] = new_hue.to_be_bytes();
                self.store.update(ATTR_CURRENT_HUE, ZclValue::U8(hue_high));
            }
        }
    }
}

impl Cluster for ColorControlCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::COLOR_CONTROL }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::SceneState(self) }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_MOVE_TO_HUE => self.move_to_hue(payload),
            CMD_MOVE_HUE => self.move_hue(payload),
            CMD_STEP_HUE => self.step_hue(payload),
            CMD_MOVE_TO_SATURATION => self.move_to_saturation(payload),
            CMD_MOVE_SATURATION => self.move_saturation(payload),
            CMD_STEP_SATURATION => self.step_saturation(payload),
            CMD_MOVE_TO_HUE_AND_SATURATION => self.move_to_hue_and_saturation(payload),
            CMD_MOVE_TO_COLOR => self.move_to_color(payload),
            CMD_MOVE_COLOR => self.move_color(payload),
            CMD_STEP_COLOR => self.step_color(payload),
            CMD_MOVE_TO_COLOR_TEMPERATURE => self.move_to_color_temperature(payload),
            CMD_ENHANCED_MOVE_TO_HUE => self.enhanced_move_to_hue(payload),
            CMD_ENHANCED_MOVE_HUE => self.enhanced_move_hue(payload),
            CMD_ENHANCED_STEP_HUE => self.enhanced_step_hue(payload),
            CMD_ENHANCED_MOVE_TO_HUE_AND_SATURATION => self.enhanced_move_to_hue_and_saturation(payload),
            CMD_STOP_MOVE_STEP => {
                self.transitions.stop_all();
                self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(0));
                Ok(())
            },
            CMD_COLOR_LOOP_SET => self.color_loop_set(payload),
            CMD_MOVE_COLOR_TEMPERATURE => self.move_color_temperature(payload),
            CMD_STEP_COLOR_TEMPERATURE => self.step_color_temperature(payload),
            _ => Err(ZclStatus::UnsupClusterCommand),
        }?;
        Ok(heapless::Vec::new())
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
    fn received_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_array([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x40, 0x41, 0x42, 0x43, 0x44, 0x47, 0x4B,
            0x4C,
        ])
    }

    /// `CurrentHue`/`CurrentSaturation`/`CurrentX`/`CurrentY`/
    /// `ColorTemperatureMireds`/`ColorMode`/`Enhanced*`/`ColorLoop*` are
    /// driven exclusively by this cluster's own color commands and
    /// transition/color-loop engine (no external hardware feed), so a Basic
    /// cluster reset stops any in-flight transition and restores them
    /// alongside the writable `Options` attribute. `ColorCapabilities` and
    /// the physical color-temperature min/max are fixed capability
    /// constants and are left untouched.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        self.transitions.stop_all();
        self.store.update(ATTR_CURRENT_HUE, ZclValue::U8(0));
        self.store.update(ATTR_CURRENT_SATURATION, ZclValue::U8(0));
        self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(0));
        self.store.update(ATTR_CURRENT_X, ZclValue::U16(0x616B));
        self.store.update(ATTR_CURRENT_Y, ZclValue::U16(0x607D));
        self.store.update(ATTR_COLOR_TEMPERATURE_MIREDS, ZclValue::U16(250));
        self.store.update(ATTR_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_XY));
        self.store.update(ATTR_OPTIONS, ZclValue::Bitmap8(0));
        self.store.update(ATTR_ENHANCED_CURRENT_HUE, ZclValue::U16(0));
        self.store.update(ATTR_ENHANCED_COLOR_MODE, ZclValue::Enum8(COLOR_MODE_XY));
        self.store.update(ATTR_COLOR_LOOP_ACTIVE, ZclValue::U8(0));
        self.store.update(ATTR_COLOR_LOOP_DIRECTION, ZclValue::U8(0));
        self.store.update(ATTR_COLOR_LOOP_TIME, ZclValue::U16(25));
    }
}

/// `value` limited to `0..=max`, as a `u8`.
fn clamp_u8(value: i32, max: u8) -> u8 { u8::try_from(value.clamp(0, i32::from(max))).unwrap_or(max) }

/// `value` limited to `0..=max`, as a `u16`.
fn clamp_u16(value: i32, max: u16) -> u16 { u16::try_from(value.clamp(0, i32::from(max))).unwrap_or(max) }

/// The first `N` bytes of a command `payload`.
fn fields<const N: usize>(payload: &[u8]) -> Result<[u8; N], ZclStatus> {
    payload.first_chunk::<N>().copied().ok_or(ZclStatus::MalformedCommand)
}

/// Deciseconds to move `distance` units at `rate` units per second: at
/// least 1 and at most `u16::MAX`, and 1 for a zero rate.
fn move_time_ds(distance: u32, rate: u32) -> u16 {
    let time_ds = distance.saturating_mul(10).checked_div(rate).unwrap_or(1).max(1);
    u16::try_from(time_ds).unwrap_or(u16::MAX)
}
