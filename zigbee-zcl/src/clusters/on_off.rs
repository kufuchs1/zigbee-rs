//! On/Off cluster (0x0006).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole, register},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs
pub const ATTR_ON_OFF: AttributeId = AttributeId(0x0000);
pub const ATTR_GLOBAL_SCENE_CONTROL: AttributeId = AttributeId(0x4000);
pub const ATTR_ON_TIME: AttributeId = AttributeId(0x4001);
pub const ATTR_OFF_WAIT_TIME: AttributeId = AttributeId(0x4002);
pub const ATTR_START_UP_ON_OFF: AttributeId = AttributeId(0x4003);

// Command IDs (client to server)
pub const CMD_OFF: CommandId = CommandId(0x00);
pub const CMD_ON: CommandId = CommandId(0x01);
pub const CMD_TOGGLE: CommandId = CommandId(0x02);
pub const CMD_OFF_WITH_EFFECT: CommandId = CommandId(0x40);
pub const CMD_ON_WITH_RECALL_GLOBAL_SCENE: CommandId = CommandId(0x41);
pub const CMD_ON_WITH_TIMED_OFF: CommandId = CommandId(0x42);

/// On/Off cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `on_off::OnOffCluster`; the rename of the cluster servers belongs \
              to the integration step"
)]
pub struct OnOffCluster {
    /// The cluster's attributes.
    store: AttributeStore<8>,
}

impl Default for OnOffCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl OnOffCluster {
    /// Apply `StartUpOnOff` on device power-on (ZCL spec §3.8.2.2.5).
    ///
    /// 0x00 = Off, 0x01 = On, 0x02 = Toggle, 0xFF = Previous (no change).
    #[inline]
    pub fn apply_startup(&mut self, previous_on: bool) {
        let startup = match self.store.get(ATTR_START_UP_ON_OFF) {
            Some(&ZclValue::Enum8(value)) => value,
            _ => 0xFF,
        };
        match startup {
            0x00 => self.set_on_off(false),
            0x01 => self.set_on_off(true),
            0x02 => self.set_on_off(!previous_on),
            _ => self.set_on_off(previous_on), // 0xFF = previous
        }
    }

    /// Current on/off state.
    #[inline]
    #[must_use = "the state is only read"]
    pub fn is_on(&self) -> bool { matches!(self.store.get(ATTR_ON_OFF), Some(&ZclValue::Bool(true))) }

    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new() -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(ATTR_ON_OFF, ZclDataType::Bool, AttributeAccess::Reportable, "OnOff"),
            ZclValue::Bool(false),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_GLOBAL_SCENE_CONTROL,
                ZclDataType::Bool,
                AttributeAccess::ReadOnly,
                "GlobalSceneControl",
            ),
            ZclValue::Bool(true),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_ON_TIME, ZclDataType::U16, AttributeAccess::ReadWrite, "OnTime"),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_OFF_WAIT_TIME, ZclDataType::U16, AttributeAccess::ReadWrite, "OffWaitTime"),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_START_UP_ON_OFF,
                ZclDataType::Enum8,
                AttributeAccess::ReadWrite,
                "StartUpOnOff",
            ),
            ZclValue::Enum8(0xFF), // Previous
        );
        Self { store }
    }

    /// Set `OnOff`.
    fn set_on_off(&mut self, on: bool) { self.store.update(ATTR_ON_OFF, ZclValue::Bool(on)); }

    /// Tick the On/Off cluster timers (call every 100ms = 1/10th second).
    ///
    /// `OnTime` and `OffWaitTime` are in 1/10th seconds per ZCL spec.
    /// When `OnTime` reaches 0 while the device is on, it turns off and
    /// `OffWaitTime` begins counting down.
    #[inline]
    pub fn tick(&mut self) { self.tick_by(1); }

    /// Advance the timers by `elapsed_deciseconds` without replaying one call
    /// per missed 100 ms period.
    #[inline]
    pub fn tick_by(&mut self, elapsed_deciseconds: u32) {
        if elapsed_deciseconds == 0 {
            return;
        }
        let on_time = self.u16_attr(ATTR_ON_TIME);
        let off_wait = self.u16_attr(ATTR_OFF_WAIT_TIME);

        match (self.is_on(), on_time, off_wait) {
            (true, 1.., _) => {
                let elapsed_on = u16::try_from(elapsed_deciseconds).map_or(on_time, |elapsed| elapsed.min(on_time));
                let new_on = on_time.saturating_sub(elapsed_on);
                self.store.update(ATTR_ON_TIME, ZclValue::U16(new_on));
                if new_on == 0 {
                    // OnTime expired — turn off, start off-wait countdown
                    self.set_on_off(false);
                    let elapsed_off = elapsed_deciseconds.saturating_sub(u32::from(elapsed_on));
                    let new_wait = off_wait.saturating_sub(u16::try_from(elapsed_off).unwrap_or(u16::MAX));
                    self.store.update(ATTR_OFF_WAIT_TIME, ZclValue::U16(new_wait));
                }
            },
            (false, _, 1..) => {
                let new_wait = off_wait.saturating_sub(u16::try_from(elapsed_deciseconds).unwrap_or(u16::MAX));
                self.store.update(ATTR_OFF_WAIT_TIME, ZclValue::U16(new_wait));
            },
            _ => {},
        }
    }

    /// Off semantics (ZCL r8 §3.8.2.3.1): `OnOff` = FALSE and `OnTime` = 0.
    fn turn_off(&mut self) {
        self.set_on_off(false);
        self.store.update(ATTR_ON_TIME, ZclValue::U16(0));
    }

    /// On semantics (ZCL r8 §3.8.2.3.2): `OnOff` = TRUE, `GlobalSceneControl` =
    /// TRUE, and `OffWaitTime` is cleared when `OnTime` is 0.
    fn turn_on(&mut self) {
        self.set_on_off(true);
        self.store.update(ATTR_GLOBAL_SCENE_CONTROL, ZclValue::Bool(true));
        if self.u16_attr(ATTR_ON_TIME) == 0 {
            self.store.update(ATTR_OFF_WAIT_TIME, ZclValue::U16(0));
        }
    }

    /// The value of the `u16` attribute `id`, 0 if it has none.
    fn u16_attr(&self, id: AttributeId) -> u16 {
        match self.store.get(id) {
            Some(&ZclValue::U16(value)) => value,
            _ => 0,
        }
    }
}

/// Attribute writes go through the cluster so `StartUpOnOff` is restricted to
/// its defined values (0x00 Off, 0x01 On, 0x02 Toggle, 0xFF Previous).
impl AttributeStoreMutAccess for OnOffCluster {
    #[inline]
    fn find(&self, id: AttributeId) -> Option<&AttributeDefinition> { self.store.find(id) }

    #[inline]
    fn set(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> {
        AttributeStoreMutAccess::validate_set(self, id, &value)?;
        self.store.set(id, value)
    }

    #[inline]
    fn set_raw(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> { self.store.set_raw(id, value) }

    #[inline]
    fn validate_set(&self, id: AttributeId, value: &ZclValue) -> Result<(), ZclStatus> {
        self.store.validate_set(id, value)?;
        match (id, value) {
            (ATTR_START_UP_ON_OFF, &ZclValue::Enum8(0x03..=0xFE)) => Err(ZclStatus::InvalidValue),
            _ => Ok(()),
        }
    }
}

impl Cluster for OnOffCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { self }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::ON_OFF }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::SceneState(self) }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_OFF => {
                self.turn_off();
                Ok(heapless::Vec::new())
            },
            CMD_ON => {
                self.turn_on();
                Ok(heapless::Vec::new())
            },
            CMD_TOGGLE => {
                if self.is_on() {
                    self.turn_off();
                } else {
                    self.turn_on();
                }
                Ok(heapless::Vec::new())
            },
            CMD_OFF_WITH_EFFECT => {
                if payload.len() < 2 {
                    return Err(ZclStatus::MalformedCommand);
                }
                // Effect ID (u8) + Effect Variant (u8) — we just turn off.
                self.store.set_raw(ATTR_GLOBAL_SCENE_CONTROL, ZclValue::Bool(false))?;
                self.turn_off();
                Ok(heapless::Vec::new())
            },
            CMD_ON_WITH_RECALL_GLOBAL_SCENE => {
                // §3.8.2.3.5: discarded while GlobalSceneControl is TRUE.
                if !matches!(self.store.get(ATTR_GLOBAL_SCENE_CONTROL), Some(&ZclValue::Bool(true))) {
                    self.turn_on();
                }
                Ok(heapless::Vec::new())
            },
            CMD_ON_WITH_TIMED_OFF => {
                let &[on_off_control, on_low, on_high, wait_low, wait_high, ..] = payload else {
                    return Err(ZclStatus::MalformedCommand);
                };
                let on_time = u16::from_le_bytes([on_low, on_high]);
                let off_wait = u16::from_le_bytes([wait_low, wait_high]);
                // §3.8.2.3.6. Bit 0 of OnOffControl: "Accept Only When On".
                if on_off_control & 0x01 != 0 && !self.is_on() {
                    return Ok(heapless::Vec::new());
                }
                let cur_wait = self.u16_attr(ATTR_OFF_WAIT_TIME);
                if !self.is_on() && cur_wait > 0 {
                    // Delayed-off guard: only shorten the remaining wait.
                    self.store.set_raw(ATTR_OFF_WAIT_TIME, ZclValue::U16(cur_wait.min(off_wait)))?;
                } else {
                    let cur_on = self.u16_attr(ATTR_ON_TIME);
                    self.turn_on();
                    self.store.set_raw(ATTR_ON_TIME, ZclValue::U16(cur_on.max(on_time)))?;
                    self.store.set_raw(ATTR_OFF_WAIT_TIME, ZclValue::U16(off_wait))?;
                }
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
        heapless::Vec::from_slice(&[0x00, 0x01, 0x02, 0x40, 0x41, 0x42]).unwrap_or_default()
    }

    /// `OnOff` and `GlobalSceneControl` are driven exclusively by this
    /// cluster's own commands (Off/On/Toggle/OffWithEffect/
    /// `OnWithRecallGlobalScene`), so a Basic cluster reset restores them to
    /// their factory-shipped values alongside the writable timers/config.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        self.store.update(ATTR_ON_OFF, ZclValue::Bool(false));
        self.store.update(ATTR_GLOBAL_SCENE_CONTROL, ZclValue::Bool(true));
        self.store.update(ATTR_ON_TIME, ZclValue::U16(0));
        self.store.update(ATTR_OFF_WAIT_TIME, ZclValue::U16(0));
        self.store.update(ATTR_START_UP_ON_OFF, ZclValue::Enum8(0xFF));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The response of a command that has none.
    const ACCEPTED: Result<heapless::Vec<u8, 64>, ZclStatus> = Ok(heapless::Vec::new());

    #[test]
    fn reset_restores_nonzero_defaults_and_clears_timers() {
        let mut cluster = OnOffCluster::new();
        assert_eq!(cluster.handle_command(CMD_ON, &[]), ACCEPTED);
        // On With Timed Off sets GlobalSceneControl (OnOff becomes TRUE);
        // Off With Effect then clears it while OffWaitTime keeps running.
        assert_eq!(cluster.handle_command(CMD_ON_WITH_TIMED_OFF, &[0x00, 0x0A, 0x00, 0x05, 0x00]), ACCEPTED);
        assert_eq!(cluster.handle_command(CMD_OFF_WITH_EFFECT, &[0x00, 0x00]), ACCEPTED);
        assert!(!cluster.is_on());
        assert_eq!(cluster.attributes().get(ATTR_OFF_WAIT_TIME), Some(&ZclValue::U16(5)));
        assert_eq!(cluster.attributes().get(ATTR_GLOBAL_SCENE_CONTROL), Some(&ZclValue::Bool(false)));

        Cluster::reset_to_factory_defaults(&mut cluster);

        assert!(!cluster.is_on());
        assert_eq!(cluster.attributes().get(ATTR_GLOBAL_SCENE_CONTROL), Some(&ZclValue::Bool(true)));
        assert_eq!(cluster.attributes().get(ATTR_ON_TIME), Some(&ZclValue::U16(0)));
        assert_eq!(cluster.attributes().get(ATTR_OFF_WAIT_TIME), Some(&ZclValue::U16(0)));
        assert_eq!(cluster.attributes().get(ATTR_START_UP_ON_OFF), Some(&ZclValue::Enum8(0xFF)));
    }

    #[test]
    fn elapsed_tick_consumes_on_time_and_remaining_off_wait_time() {
        let mut cluster = OnOffCluster::new();
        assert_eq!(cluster.handle_command(CMD_ON_WITH_TIMED_OFF, &[0x00, 0x03, 0x00, 0x05, 0x00]), ACCEPTED);

        cluster.tick_by(4);

        assert!(!cluster.is_on());
        assert_eq!(cluster.attributes().get(ATTR_ON_TIME), Some(&ZclValue::U16(0)));
        assert_eq!(cluster.attributes().get(ATTR_OFF_WAIT_TIME), Some(&ZclValue::U16(4)));
    }

    /// Send On With Timed Off with `control`, `on_time` and `off_wait`.
    fn timed(cluster: &mut OnOffCluster, control: u8, on_time: u16, off_wait: u16) {
        let [on_low, on_high] = on_time.to_le_bytes();
        let [wait_low, wait_high] = off_wait.to_le_bytes();
        let payload = [control, on_low, on_high, wait_low, wait_high];
        assert_eq!(cluster.handle_command(CMD_ON_WITH_TIMED_OFF, &payload), ACCEPTED);
    }

    #[test]
    fn off_clears_on_time_and_on_clears_off_wait_when_on_time_is_zero() {
        let mut cluster = OnOffCluster::new();
        timed(&mut cluster, 0, 50, 30);
        assert_eq!((cluster.u16_attr(ATTR_ON_TIME), cluster.u16_attr(ATTR_OFF_WAIT_TIME)), (50, 30));
        assert_eq!(cluster.handle_command(CMD_OFF, &[]), ACCEPTED);
        assert!(!cluster.is_on());
        assert_eq!(cluster.u16_attr(ATTR_ON_TIME), 0);
        assert_eq!(cluster.u16_attr(ATTR_OFF_WAIT_TIME), 30);
        assert_eq!(cluster.handle_command(CMD_ON, &[]), ACCEPTED);
        assert_eq!(cluster.u16_attr(ATTR_OFF_WAIT_TIME), 0);
        // Toggle to off also clears OnTime.
        timed(&mut cluster, 0, 50, 30);
        assert_eq!(cluster.handle_command(CMD_TOGGLE, &[]), ACCEPTED);
        assert_eq!(cluster.u16_attr(ATTR_ON_TIME), 0);
    }

    #[test]
    fn on_with_timed_off_follows_the_spec_rules() {
        let mut cluster = OnOffCluster::new();
        // Accept-only-when-on while off: discarded.
        timed(&mut cluster, 1, 50, 30);
        assert!(!cluster.is_on());
        assert_eq!(cluster.u16_attr(ATTR_ON_TIME), 0);
        // OnTime = max(current, new).
        timed(&mut cluster, 0, 50, 30);
        timed(&mut cluster, 0, 20, 10);
        assert!(cluster.is_on());
        assert_eq!((cluster.u16_attr(ATTR_ON_TIME), cluster.u16_attr(ATTR_OFF_WAIT_TIME)), (50, 10));
        // Off with OffWaitTime > 0: only shorten the wait, stay off.
        assert_eq!(cluster.handle_command(CMD_OFF, &[]), ACCEPTED);
        timed(&mut cluster, 0, 70, 40);
        assert!(!cluster.is_on());
        assert_eq!(cluster.u16_attr(ATTR_OFF_WAIT_TIME), 10);
        timed(&mut cluster, 0, 70, 5);
        assert_eq!(cluster.u16_attr(ATTR_OFF_WAIT_TIME), 5);
    }

    #[test]
    fn start_up_on_off_rejects_reserved_values() {
        let mut cluster = OnOffCluster::new();
        for value in [0x00, 0x01, 0x02, 0xFF] {
            assert_eq!(cluster.attributes_mut().set(ATTR_START_UP_ON_OFF, ZclValue::Enum8(value)), Ok(()));
        }
        for value in [0x03, 0x80, 0xFE] {
            assert_eq!(
                cluster.attributes_mut().set(ATTR_START_UP_ON_OFF, ZclValue::Enum8(value)),
                Err(ZclStatus::InvalidValue)
            );
        }
    }

    #[test]
    fn long_ticks_saturate_the_timers() {
        let mut cluster = OnOffCluster::new();
        timed(&mut cluster, 0, 10, 0xFFF0);
        cluster.tick_by(0x1_0000);
        assert!(!cluster.is_on());
        assert_eq!((cluster.u16_attr(ATTR_ON_TIME), cluster.u16_attr(ATTR_OFF_WAIT_TIME)), (0, 0));
        // 66 516 deciseconds: 1000 on, then 65 516 of the 65 520 off-wait.
        timed(&mut cluster, 0, 1000, 0xFFF0);
        cluster.tick_by(66_516);
        assert!(!cluster.is_on());
        assert_eq!(cluster.u16_attr(ATTR_OFF_WAIT_TIME), 4);
    }
}
