//! Level Control cluster (0x0008).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole, register},
    data_types::{ZclDataType, ZclValue},
    transition::TransitionManager,
};
use core::num::NonZeroU16;

// Attribute IDs
pub const ATTR_CURRENT_LEVEL: AttributeId = AttributeId(0x0000);
pub const ATTR_REMAINING_TIME: AttributeId = AttributeId(0x0001);
pub const ATTR_MIN_LEVEL: AttributeId = AttributeId(0x0002);
pub const ATTR_MAX_LEVEL: AttributeId = AttributeId(0x0003);
pub const ATTR_ON_OFF_TRANSITION_TIME: AttributeId = AttributeId(0x0010);
pub const ATTR_ON_LEVEL: AttributeId = AttributeId(0x0011);
pub const ATTR_STARTUP_CURRENT_LEVEL: AttributeId = AttributeId(0x4000);
pub const ATTR_OPTIONS: AttributeId = AttributeId(0x000F);

// Command IDs
pub const CMD_MOVE_TO_LEVEL: CommandId = CommandId(0x00);
pub const CMD_MOVE: CommandId = CommandId(0x01);
pub const CMD_STEP: CommandId = CommandId(0x02);
pub const CMD_STOP: CommandId = CommandId(0x03);
pub const CMD_MOVE_TO_LEVEL_WITH_ON_OFF: CommandId = CommandId(0x04);
pub const CMD_MOVE_WITH_ON_OFF: CommandId = CommandId(0x05);
pub const CMD_STEP_WITH_ON_OFF: CommandId = CommandId(0x06);
pub const CMD_STOP_WITH_ON_OFF: CommandId = CommandId(0x07);

/// Level Control cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `level_control::LevelControlCluster`; the rename of the cluster \
              servers belongs to the integration step"
)]
#[expect(
    clippy::partial_pub_fields,
    reason = "zigbee-runtime reads the transitions of the cluster it wraps; the accessor belongs to the integration \
              step"
)]
pub struct LevelControlCluster {
    /// The cluster's attributes.
    store:           AttributeStore<10>,
    /// The running `CurrentLevel` transition.
    pub transitions: TransitionManager<2>,
}

impl Default for LevelControlCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl LevelControlCluster {
    /// Get the current level.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn current_level(&self) -> u8 {
        match self.store.get(ATTR_CURRENT_LEVEL) {
            Some(&ZclValue::U8(value)) => value,
            _ => 0,
        }
    }

    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new() -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(ATTR_CURRENT_LEVEL, ZclDataType::U8, AttributeAccess::Reportable, "CurrentLevel"),
            ZclValue::U8(0x00),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_REMAINING_TIME, ZclDataType::U16, AttributeAccess::ReadOnly, "RemainingTime"),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_MIN_LEVEL, ZclDataType::U8, AttributeAccess::ReadOnly, "MinLevel"),
            ZclValue::U8(0x01),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_MAX_LEVEL, ZclDataType::U8, AttributeAccess::ReadOnly, "MaxLevel"),
            ZclValue::U8(0xFE),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_ON_OFF_TRANSITION_TIME,
                ZclDataType::U16,
                AttributeAccess::ReadWrite,
                "OnOffTransitionTime",
            ),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_ON_LEVEL, ZclDataType::U8, AttributeAccess::ReadWrite, "OnLevel"),
            ZclValue::U8(0xFF),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_OPTIONS, ZclDataType::Bitmap8, AttributeAccess::ReadWrite, "Options"),
            ZclValue::Bitmap8(0x00),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_STARTUP_CURRENT_LEVEL,
                ZclDataType::U8,
                AttributeAccess::ReadWrite,
                "StartUpCurrentLevel",
            ),
            ZclValue::U8(0xFF),
        );
        Self { store, transitions: TransitionManager::new() }
    }

    /// Set `CurrentLevel`.
    fn set_level(&mut self, level: u8) { self.store.update(ATTR_CURRENT_LEVEL, ZclValue::U8(level)); }

    /// Advance all active transitions by `elapsed_ds` deciseconds.
    /// Updates `CurrentLevel` and `RemainingTime` attributes.
    #[inline]
    pub fn tick(&mut self, elapsed_ds: u16) {
        let updates = self.transitions.tick(elapsed_ds);
        for (attr_id, value) in updates {
            if attr_id == ATTR_CURRENT_LEVEL.0 {
                let clamped = u8::try_from(value.clamp(0_i32, 254_i32)).unwrap_or(0xFE);
                self.store.update(ATTR_CURRENT_LEVEL, ZclValue::U8(clamped));
            }
        }
        let remaining = self.transitions.max_remaining_ds();
        self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(remaining));
    }
}

impl Cluster for LevelControlCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::LEVEL_CONTROL }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::SceneState(self) }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_MOVE_TO_LEVEL | CMD_MOVE_TO_LEVEL_WITH_ON_OFF => {
                let &[level, time_low, time_high, ..] = payload else {
                    return Err(ZclStatus::MalformedCommand);
                };
                // Level range is 0x00..=0xFE (ZCL r8 §3.10.2.4.1.1).
                if level == 0xFF {
                    return Err(ZclStatus::InvalidField);
                }
                let mut transition_time = u16::from_le_bytes([time_low, time_high]);
                // 0xFFFF: use OnOffTransitionTime (ZCL r8 §3.10.2.4.1.2).
                if transition_time == 0xFFFF {
                    transition_time = match self.store.get(ATTR_ON_OFF_TRANSITION_TIME) {
                        Some(&ZclValue::U16(time)) => time,
                        _ => 0,
                    };
                }
                if transition_time == 0 {
                    self.set_level(level);
                    self.transitions.stop(ATTR_CURRENT_LEVEL.0);
                    self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(0));
                } else {
                    let current = i32::from(self.current_level());
                    self.transitions.start(ATTR_CURRENT_LEVEL.0, current, i32::from(level), transition_time);
                    self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(transition_time));
                }
                Ok(heapless::Vec::new())
            },
            CMD_MOVE | CMD_MOVE_WITH_ON_OFF => {
                // Mode 0 moves up, 1 down.
                let &[mode, rate, ..] = payload else {
                    return Err(ZclStatus::MalformedCommand);
                };
                let current = self.current_level();
                let target: u8 = if mode == 0 { 0xFE } else { 0x00 };
                if let Some(units_per_second) = NonZeroU16::new(u16::from(rate)) {
                    let diff = u16::from(if mode == 0 {
                        target.saturating_sub(current)
                    } else {
                        current.saturating_sub(target)
                    });
                    // rate is in units/second, time in deciseconds
                    let time_ds = diff.saturating_mul(10).div_euclid(units_per_second.get()).max(1);
                    self.transitions.start(ATTR_CURRENT_LEVEL.0, i32::from(current), i32::from(target), time_ds);
                    self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(time_ds));
                } else {
                    self.set_level(target);
                    self.transitions.stop(ATTR_CURRENT_LEVEL.0);
                    self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(0));
                }
                Ok(heapless::Vec::new())
            },
            CMD_STEP | CMD_STEP_WITH_ON_OFF => {
                let &[mode, step_size, time_low, time_high, ..] = payload else {
                    return Err(ZclStatus::MalformedCommand);
                };
                let mut transition_time = u16::from_le_bytes([time_low, time_high]);
                // 0xFFFF: move as fast as able (ZCL r8 §3.10.2.4.3.3).
                if transition_time == 0xFFFF {
                    transition_time = 0;
                }
                let current = self.current_level();
                let new_level = if mode == 0 {
                    current.saturating_add(step_size).min(0xFE)
                } else {
                    current.saturating_sub(step_size).max(0x01)
                };
                if transition_time == 0 {
                    self.set_level(new_level);
                    self.transitions.stop(ATTR_CURRENT_LEVEL.0);
                    self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(0));
                } else {
                    self.transitions.start(
                        ATTR_CURRENT_LEVEL.0,
                        i32::from(current),
                        i32::from(new_level),
                        transition_time,
                    );
                    self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(transition_time));
                }
                Ok(heapless::Vec::new())
            },
            CMD_STOP | CMD_STOP_WITH_ON_OFF => {
                self.transitions.stop_all();
                self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(0));
                Ok(heapless::Vec::new())
            },
            _ => Err(ZclStatus::UnsupClusterCommand),
        }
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
        heapless::Vec::from_slice(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]).unwrap_or_default()
    }

    /// `CurrentLevel`/`RemainingTime` are driven exclusively by this
    /// cluster's own Move/Step/MoveToLevel commands and transition engine
    /// (no external hardware feed), so a Basic cluster reset stops any
    /// in-flight transition and restores them alongside the writable
    /// configuration attributes. `MinLevel`/`MaxLevel` are fixed spec
    /// constants and are left untouched.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        self.transitions.stop_all();
        self.store.update(ATTR_CURRENT_LEVEL, ZclValue::U8(0x00));
        self.store.update(ATTR_REMAINING_TIME, ZclValue::U16(0));
        self.store.update(ATTR_ON_OFF_TRANSITION_TIME, ZclValue::U16(0));
        self.store.update(ATTR_ON_LEVEL, ZclValue::U8(0xFF));
        self.store.update(ATTR_OPTIONS, ZclValue::Bitmap8(0x00));
        self.store.update(ATTR_STARTUP_CURRENT_LEVEL, ZclValue::U8(0xFF));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The response of a command that has none.
    const ACCEPTED: Result<heapless::Vec<u8, 64>, ZclStatus> = Ok(heapless::Vec::new());

    #[test]
    fn reset_stops_transitions_and_restores_nonzero_defaults() {
        let mut cluster = LevelControlCluster::new();
        assert_eq!(cluster.handle_command(CMD_MOVE_TO_LEVEL, &[0x80, 0x64, 0x00]), ACCEPTED);
        assert_eq!(cluster.attributes_mut().set(ATTR_ON_LEVEL, ZclValue::U8(10)), Ok(()));
        assert_eq!(cluster.attributes_mut().set(ATTR_STARTUP_CURRENT_LEVEL, ZclValue::U8(10)), Ok(()));
        assert_ne!(cluster.attributes().get(ATTR_REMAINING_TIME), Some(&ZclValue::U16(0)));

        Cluster::reset_to_factory_defaults(&mut cluster);

        assert_eq!(cluster.current_level(), 0x00);
        assert_eq!(cluster.attributes().get(ATTR_REMAINING_TIME), Some(&ZclValue::U16(0)));
        assert_eq!(cluster.attributes().get(ATTR_ON_LEVEL), Some(&ZclValue::U8(0xFF)));
        assert_eq!(cluster.attributes().get(ATTR_STARTUP_CURRENT_LEVEL), Some(&ZclValue::U8(0xFF)));
        // Transition engine must actually be stopped, not just RemainingTime
        // zeroed — advancing time should produce no further updates.
        cluster.tick(100);
        assert_eq!(cluster.current_level(), 0x00);
    }

    #[test]
    fn move_to_level_rejects_0xff_and_uses_on_off_transition_time_for_0xffff() {
        let mut cluster = LevelControlCluster::new();
        assert_eq!(cluster.handle_command(CMD_MOVE_TO_LEVEL, &[0xFF, 0, 0]), Err(ZclStatus::InvalidField));
        // OnOffTransitionTime = 0 → immediate.
        assert_eq!(cluster.handle_command(CMD_MOVE_TO_LEVEL, &[0x40, 0xFF, 0xFF]), ACCEPTED);
        assert_eq!(cluster.current_level(), 0x40);
        // OnOffTransitionTime = 20 ds → a 2 s transition.
        assert_eq!(cluster.attributes_mut().set(ATTR_ON_OFF_TRANSITION_TIME, ZclValue::U16(20)), Ok(()));
        assert_eq!(cluster.handle_command(CMD_MOVE_TO_LEVEL, &[0x80, 0xFF, 0xFF]), ACCEPTED);
        assert_eq!(cluster.attributes().get(ATTR_REMAINING_TIME), Some(&ZclValue::U16(20)));
        cluster.tick(20);
        assert_eq!(cluster.current_level(), 0x80);
    }

    #[test]
    fn move_takes_the_distance_over_the_rate() {
        let mut cluster = LevelControlCluster::new();
        assert_eq!(cluster.handle_command(CMD_MOVE_TO_LEVEL, &[0x10, 0, 0]), ACCEPTED);
        // Up from 0x10 to 0xFE at 50 units/s: 238 units in 47 ds.
        assert_eq!(cluster.handle_command(CMD_MOVE, &[0, 50]), ACCEPTED);
        assert_eq!(cluster.attributes().get(ATTR_REMAINING_TIME), Some(&ZclValue::U16(47)));
        // Rate 0 jumps to the end of the range.
        assert_eq!(cluster.handle_command(CMD_MOVE, &[1, 0]), ACCEPTED);
        assert_eq!(cluster.current_level(), 0x00);
        assert_eq!(cluster.attributes().get(ATTR_REMAINING_TIME), Some(&ZclValue::U16(0)));
        // Already at the bottom: the shortest transition.
        assert_eq!(cluster.handle_command(CMD_MOVE, &[1, 10]), ACCEPTED);
        assert_eq!(cluster.attributes().get(ATTR_REMAINING_TIME), Some(&ZclValue::U16(1)));
    }
}
