//! Thermostat cluster (0x0201).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs (temperature values in 0.01 deg C).
pub const ATTR_LOCAL_TEMPERATURE: AttributeId = AttributeId(0x0000);
pub const ATTR_OUTDOOR_TEMPERATURE: AttributeId = AttributeId(0x0001);
pub const ATTR_OCCUPANCY: AttributeId = AttributeId(0x0002);
pub const ATTR_ABS_MIN_HEAT_SETPOINT_LIMIT: AttributeId = AttributeId(0x0003);
pub const ATTR_ABS_MAX_HEAT_SETPOINT_LIMIT: AttributeId = AttributeId(0x0004);
pub const ATTR_ABS_MIN_COOL_SETPOINT_LIMIT: AttributeId = AttributeId(0x0005);
pub const ATTR_ABS_MAX_COOL_SETPOINT_LIMIT: AttributeId = AttributeId(0x0006);
pub const ATTR_OCCUPIED_COOLING_SETPOINT: AttributeId = AttributeId(0x0011);
pub const ATTR_OCCUPIED_HEATING_SETPOINT: AttributeId = AttributeId(0x0012);
pub const ATTR_MIN_HEAT_SETPOINT_LIMIT: AttributeId = AttributeId(0x0015);
pub const ATTR_MAX_HEAT_SETPOINT_LIMIT: AttributeId = AttributeId(0x0016);
pub const ATTR_MIN_COOL_SETPOINT_LIMIT: AttributeId = AttributeId(0x0017);
pub const ATTR_MAX_COOL_SETPOINT_LIMIT: AttributeId = AttributeId(0x0018);
pub const ATTR_CONTROL_SEQUENCE_OF_OPERATION: AttributeId = AttributeId(0x001B);
pub const ATTR_SYSTEM_MODE: AttributeId = AttributeId(0x001C);
pub const ATTR_THERMOSTAT_RUNNING_MODE: AttributeId = AttributeId(0x001E);

// System mode values
pub const SYSTEM_MODE_OFF: u8 = 0x00;
pub const SYSTEM_MODE_AUTO: u8 = 0x01;
pub const SYSTEM_MODE_COOL: u8 = 0x03;
pub const SYSTEM_MODE_HEAT: u8 = 0x04;
pub const SYSTEM_MODE_EMERGENCY_HEAT: u8 = 0x05;
pub const SYSTEM_MODE_FAN_ONLY: u8 = 0x07;

// Command IDs (client to server)
pub const CMD_SETPOINT_RAISE_LOWER: CommandId = CommandId(0x00);
pub const CMD_SET_WEEKLY_SCHEDULE: CommandId = CommandId(0x01);
pub const CMD_GET_WEEKLY_SCHEDULE: CommandId = CommandId(0x02);
pub const CMD_CLEAR_WEEKLY_SCHEDULE: CommandId = CommandId(0x03);

// Command IDs (server to client)
pub const CMD_GET_WEEKLY_SCHEDULE_RESPONSE: CommandId = CommandId(0x00);

/// `OccupiedCoolingSetpoint` of a new cluster: 26.00 °C.
const DEFAULT_OCCUPIED_COOLING_SETPOINT: i16 = 2600;
/// `OccupiedHeatingSetpoint` of a new cluster: 20.00 °C.
const DEFAULT_OCCUPIED_HEATING_SETPOINT: i16 = 2000;
/// Lowest heating setpoint of a new cluster: 7.00 °C.
const DEFAULT_MIN_HEAT_SETPOINT_LIMIT: i16 = 700;
/// Highest heating setpoint of a new cluster: 30.00 °C.
const DEFAULT_MAX_HEAT_SETPOINT_LIMIT: i16 = 3000;
/// Lowest cooling setpoint of a new cluster: 16.00 °C.
const DEFAULT_MIN_COOL_SETPOINT_LIMIT: i16 = 1600;
/// Highest cooling setpoint of a new cluster: 32.00 °C.
const DEFAULT_MAX_COOL_SETPOINT_LIMIT: i16 = 3200;
/// `ControlSequenceOfOperation`: cooling and heating.
const CONTROL_SEQUENCE_COOLING_AND_HEATING: u8 = 0x04;
/// `Occupancy` bit 0: the space is occupied.
const OCCUPANCY_OCCUPIED: u8 = 0x01;

/// Setpoint Raise/Lower mode: the heating setpoint.
const SETPOINT_MODE_HEAT: u8 = 0x00;
/// Setpoint Raise/Lower mode: the cooling setpoint.
const SETPOINT_MODE_COOL: u8 = 0x01;
/// Setpoint Raise/Lower mode: both setpoints.
const SETPOINT_MODE_BOTH: u8 = 0x02;
/// Setpoint Raise/Lower steps are 0.1 °C, setpoints 0.01 °C.
const SETPOINT_STEP_HUNDREDTHS: i16 = 10;

/// Weekly schedule mode bit: transitions carry a heating setpoint.
const SCHEDULE_MODE_HEAT: u8 = 0x01;
/// Weekly schedule mode bit: transitions carry a cooling setpoint.
const SCHEDULE_MODE_COOL: u8 = 0x02;

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 16] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LOCAL_TEMPERATURE,
            ZclDataType::I16,
            AttributeAccess::Reportable,
            "LocalTemperature",
        ),
        value:      ZclValue::I16(2200),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_OUTDOOR_TEMPERATURE,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "OutdoorTemperature",
        ),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_OCCUPANCY, ZclDataType::U8, AttributeAccess::ReadOnly, "Occupancy"),
        value:      ZclValue::U8(OCCUPANCY_OCCUPIED),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ABS_MIN_HEAT_SETPOINT_LIMIT,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "AbsMinHeatSetpointLimit",
        ),
        value:      ZclValue::I16(DEFAULT_MIN_HEAT_SETPOINT_LIMIT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ABS_MAX_HEAT_SETPOINT_LIMIT,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "AbsMaxHeatSetpointLimit",
        ),
        value:      ZclValue::I16(DEFAULT_MAX_HEAT_SETPOINT_LIMIT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ABS_MIN_COOL_SETPOINT_LIMIT,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "AbsMinCoolSetpointLimit",
        ),
        value:      ZclValue::I16(DEFAULT_MIN_COOL_SETPOINT_LIMIT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ABS_MAX_COOL_SETPOINT_LIMIT,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "AbsMaxCoolSetpointLimit",
        ),
        value:      ZclValue::I16(DEFAULT_MAX_COOL_SETPOINT_LIMIT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_OCCUPIED_COOLING_SETPOINT,
            ZclDataType::I16,
            AttributeAccess::ReadWrite,
            "OccupiedCoolingSetpoint",
        ),
        value:      ZclValue::I16(DEFAULT_OCCUPIED_COOLING_SETPOINT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_OCCUPIED_HEATING_SETPOINT,
            ZclDataType::I16,
            AttributeAccess::ReadWrite,
            "OccupiedHeatingSetpoint",
        ),
        value:      ZclValue::I16(DEFAULT_OCCUPIED_HEATING_SETPOINT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_HEAT_SETPOINT_LIMIT,
            ZclDataType::I16,
            AttributeAccess::ReadWrite,
            "MinHeatSetpointLimit",
        ),
        value:      ZclValue::I16(DEFAULT_MIN_HEAT_SETPOINT_LIMIT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAX_HEAT_SETPOINT_LIMIT,
            ZclDataType::I16,
            AttributeAccess::ReadWrite,
            "MaxHeatSetpointLimit",
        ),
        value:      ZclValue::I16(DEFAULT_MAX_HEAT_SETPOINT_LIMIT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_COOL_SETPOINT_LIMIT,
            ZclDataType::I16,
            AttributeAccess::ReadWrite,
            "MinCoolSetpointLimit",
        ),
        value:      ZclValue::I16(DEFAULT_MIN_COOL_SETPOINT_LIMIT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAX_COOL_SETPOINT_LIMIT,
            ZclDataType::I16,
            AttributeAccess::ReadWrite,
            "MaxCoolSetpointLimit",
        ),
        value:      ZclValue::I16(DEFAULT_MAX_COOL_SETPOINT_LIMIT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_CONTROL_SEQUENCE_OF_OPERATION,
            ZclDataType::Enum8,
            AttributeAccess::ReadWrite,
            "ControlSequenceOfOperation",
        ),
        value:      ZclValue::Enum8(CONTROL_SEQUENCE_COOLING_AND_HEATING),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_SYSTEM_MODE,
            ZclDataType::Enum8,
            AttributeAccess::ReadWrite,
            "SystemMode",
        ),
        value:      ZclValue::Enum8(SYSTEM_MODE_AUTO),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_THERMOSTAT_RUNNING_MODE,
            ZclDataType::Enum8,
            AttributeAccess::ReadOnly,
            "ThermostatRunningMode",
        ),
        value:      ZclValue::Enum8(SYSTEM_MODE_OFF),
    },
];

/// A single schedule transition (time + setpoints).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ScheduleTransition {
    /// The cooling setpoint from this transition on (0.01 °C), when the
    /// entry's mode has cooling.
    pub cool_setpoint:   Option<i16>,
    /// The heating setpoint from this transition on (0.01 °C), when the
    /// entry's mode has heating.
    pub heat_setpoint:   Option<i16>,
    /// Minutes since midnight.
    pub transition_time: u16,
}

/// A weekly schedule entry for one or more days.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct WeeklyScheduleEntry {
    /// The days the entry applies to: bit 0 = Sunday … bit 6 = Saturday.
    pub days_of_week: u8,
    /// The setpoints of its transitions: 0x01 heat, 0x02 cool, 0x03 both.
    pub mode:         u8,
    /// The day's transitions.
    pub transitions:  heapless::Vec<ScheduleTransition, 10>,
}

/// Thermostat cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::thermostat::ThermostatCluster`; the rename belongs to the integration step"
)]
pub struct ThermostatCluster {
    /// The weekly schedule, one entry per days and mode.
    schedule: heapless::Vec<WeeklyScheduleEntry, 16>,
    /// The cluster's attributes.
    store:    AttributeStore<18>,
}

impl Default for ThermostatCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl ThermostatCluster {
    /// The value of the 8-bit enumeration attribute `id`, `default` when
    /// unset.
    fn enum8(&self, id: AttributeId, default: u8) -> u8 {
        match self.store.get(id) {
            Some(&ZclValue::Enum8(value)) => value,
            _ => default,
        }
    }

    /// Answer Get Weekly Schedule with the first entry for any of the
    /// requested days and modes, or an empty schedule for them.
    fn get_weekly_schedule(&self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        // Payload: days_to_return(u8) + mode_to_return(u8)
        let &[days_to_return, mode_to_return] = payload.first_chunk::<2>().ok_or(ZclStatus::MalformedCommand)?;
        let mut resp = heapless::Vec::new();
        let Some(entry) = self
            .schedule
            .iter()
            .find(|entry| entry.days_of_week & days_to_return != 0 && entry.mode & mode_to_return != 0)
        else {
            // Return empty schedule for requested days/mode
            resp.extend_from_slice(&[0, days_to_return, mode_to_return])
                .map_err(|_full| ZclStatus::InsufficientSpace)?;
            return Ok(resp);
        };
        let count = u8::try_from(entry.transitions.len()).map_err(|_too_many| ZclStatus::InsufficientSpace)?;
        resp.extend_from_slice(&[count, entry.days_of_week, entry.mode])
            .map_err(|_full| ZclStatus::InsufficientSpace)?;
        for transition in &entry.transitions {
            resp.extend_from_slice(&transition.transition_time.to_le_bytes())
                .map_err(|_full| ZclStatus::InsufficientSpace)?;
            if entry.mode & SCHEDULE_MODE_HEAT != 0 {
                resp.extend_from_slice(&transition.heat_setpoint.unwrap_or(0).to_le_bytes())
                    .map_err(|_full| ZclStatus::InsufficientSpace)?;
            }
            if entry.mode & SCHEDULE_MODE_COOL != 0 {
                resp.extend_from_slice(&transition.cool_setpoint.unwrap_or(0).to_le_bytes())
                    .map_err(|_full| ZclStatus::InsufficientSpace)?;
            }
        }
        Ok(resp)
    }

    /// The value of the 16-bit signed attribute `id`, `default` when unset.
    fn i16_attribute(&self, id: AttributeId, default: i16) -> i16 {
        match self.store.get(id) {
            Some(&ZclValue::I16(value)) => value,
            _ => default,
        }
    }

    /// A cluster with every attribute at its default and an empty schedule.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self {
        Self { schedule: heapless::Vec::new(), store: AttributeStore::from_array(ATTRIBUTES) }
    }

    /// The setpoint at the front of `bytes` when `present`, and the bytes
    /// after it.
    fn schedule_setpoint(bytes: &[u8], present: bool) -> Result<(Option<i16>, &[u8]), ZclStatus> {
        if !present {
            return Ok((None, bytes));
        }
        let (&setpoint, rest) = bytes.split_first_chunk::<2>().ok_or(ZclStatus::MalformedCommand)?;
        Ok((Some(i16::from_le_bytes(setpoint)), rest))
    }

    /// Update the local temperature reading (in 0.01 deg C).
    #[inline]
    pub fn set_local_temperature(&mut self, hundredths: i16) {
        self.store.update(ATTR_LOCAL_TEMPERATURE, ZclValue::I16(hundredths));
    }

    /// Store a Set Weekly Schedule entry, replacing the one for the same days
    /// and mode.
    fn set_weekly_schedule(&mut self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        // Payload: num_transitions(u8) + day_of_week(u8) + mode(u8) +
        // transitions
        let (&[num_transitions, day_of_week, mode], mut rest) =
            payload.split_first_chunk::<3>().ok_or(ZclStatus::MalformedCommand)?;
        let mut transitions = heapless::Vec::new();
        for _ in 0..num_transitions {
            let (&time, after_time) = rest.split_first_chunk::<2>().ok_or(ZclStatus::MalformedCommand)?;
            let (heat_setpoint, after_heat) = Self::schedule_setpoint(after_time, mode & SCHEDULE_MODE_HEAT != 0)?;
            let (cool_setpoint, after_cool) = Self::schedule_setpoint(after_heat, mode & SCHEDULE_MODE_COOL != 0)?;
            rest = after_cool;
            transitions
                .push(ScheduleTransition { cool_setpoint, heat_setpoint, transition_time: u16::from_le_bytes(time) })
                .map_err(|_full| ZclStatus::InsufficientSpace)?;
        }
        let entry = WeeklyScheduleEntry { days_of_week: day_of_week, mode, transitions };
        // Replace any existing entry for same days+mode, or append
        if let Some(existing) =
            self.schedule.iter_mut().find(|existing| existing.days_of_week == day_of_week && existing.mode == mode)
        {
            *existing = entry;
        } else {
            self.schedule.push(entry).map_err(|_full| ZclStatus::InsufficientSpace)?;
        }
        Ok(heapless::Vec::new())
    }

    /// Raise or lower the setpoints Setpoint Raise/Lower names by its amount
    /// in 0.1 °C steps.
    fn setpoint_raise_lower(&mut self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        let &[mode, amount] = payload.first_chunk::<2>().ok_or(ZclStatus::MalformedCommand)?;
        // Convert to 0.01 deg C
        let delta = i16::from(amount.cast_signed()).saturating_mul(SETPOINT_STEP_HUNDREDTHS);
        if matches!(mode, SETPOINT_MODE_HEAT | SETPOINT_MODE_BOTH)
            && let Some(&ZclValue::I16(current)) = self.store.get(ATTR_OCCUPIED_HEATING_SETPOINT)
        {
            self.store.update(ATTR_OCCUPIED_HEATING_SETPOINT, ZclValue::I16(current.saturating_add(delta)));
        }
        if matches!(mode, SETPOINT_MODE_COOL | SETPOINT_MODE_BOTH)
            && let Some(&ZclValue::I16(current)) = self.store.get(ATTR_OCCUPIED_COOLING_SETPOINT)
        {
            self.store.update(ATTR_OCCUPIED_COOLING_SETPOINT, ZclValue::I16(current.saturating_add(delta)));
        }
        Ok(heapless::Vec::new())
    }

    /// Advance schedule execution.
    ///
    /// `day_of_week` is a bitmask (bit 0 = Sunday … bit 6 = Saturday).
    /// `minutes_since_midnight` is the current time of day in minutes.
    ///
    /// Finds the latest schedule transition that has already passed for the
    /// given day and applies its setpoints, then updates running mode.
    #[inline]
    pub fn tick(&mut self, day_of_week: u8, minutes_since_midnight: u16) {
        // The last of the latest transitions wins.
        let current = self
            .schedule
            .iter()
            .filter(|entry| entry.days_of_week & day_of_week != 0)
            .flat_map(|entry| entry.transitions.iter())
            .filter(|transition| transition.transition_time <= minutes_since_midnight)
            .max_by_key(|transition| transition.transition_time);
        if let Some(transition) = current {
            if let Some(heat) = transition.heat_setpoint {
                self.store.update(ATTR_OCCUPIED_HEATING_SETPOINT, ZclValue::I16(heat));
            }
            if let Some(cool) = transition.cool_setpoint {
                self.store.update(ATTR_OCCUPIED_COOLING_SETPOINT, ZclValue::I16(cool));
            }
        }

        // Update running mode based on system mode and current temperature vs
        // setpoints
        let system_mode = self.enum8(ATTR_SYSTEM_MODE, SYSTEM_MODE_OFF);
        let local_temp = self.i16_attribute(ATTR_LOCAL_TEMPERATURE, 0);
        let heat_sp = self.i16_attribute(ATTR_OCCUPIED_HEATING_SETPOINT, DEFAULT_OCCUPIED_HEATING_SETPOINT);
        let cool_sp = self.i16_attribute(ATTR_OCCUPIED_COOLING_SETPOINT, DEFAULT_OCCUPIED_COOLING_SETPOINT);

        let running_mode = match system_mode {
            // Auto heats first, then cools.
            SYSTEM_MODE_HEAT | SYSTEM_MODE_EMERGENCY_HEAT | SYSTEM_MODE_AUTO if local_temp < heat_sp => {
                SYSTEM_MODE_HEAT
            },
            SYSTEM_MODE_COOL | SYSTEM_MODE_AUTO if local_temp > cool_sp => SYSTEM_MODE_COOL,
            // Off, fan only, unknown modes and setpoints already reached.
            _ => SYSTEM_MODE_OFF,
        };
        self.store.update(ATTR_THERMOSTAT_RUNNING_MODE, ZclValue::Enum8(running_mode));
    }
}

impl Cluster for ThermostatCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::THERMOSTAT }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_array([CMD_GET_WEEKLY_SCHEDULE_RESPONSE.0])
    }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_SETPOINT_RAISE_LOWER => self.setpoint_raise_lower(payload),
            CMD_SET_WEEKLY_SCHEDULE => self.set_weekly_schedule(payload),
            CMD_GET_WEEKLY_SCHEDULE => self.get_weekly_schedule(payload),
            CMD_CLEAR_WEEKLY_SCHEDULE => {
                self.schedule.clear();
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
        heapless::Vec::from_array([
            CMD_SETPOINT_RAISE_LOWER.0,
            CMD_SET_WEEKLY_SCHEDULE.0,
            CMD_GET_WEEKLY_SCHEDULE.0,
            CMD_CLEAR_WEEKLY_SCHEDULE.0,
        ])
    }

    /// `LocalTemperature`/`OutdoorTemperature`/`Occupancy` are live sensor
    /// readings fed by the driver and the absolute setpoint limits are
    /// fixed spec constants — all preserved. The weekly schedule table is
    /// owned entirely by this cluster (not a binding/group relationship),
    /// so it is cleared the same way `ClearWeeklySchedule` does.
    /// `ThermostatRunningMode` is a derived read-only value recomputed by
    /// `tick` from the writable attributes reset below.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        self.schedule.clear();
        self.store.update(ATTR_OCCUPIED_COOLING_SETPOINT, ZclValue::I16(DEFAULT_OCCUPIED_COOLING_SETPOINT));
        self.store.update(ATTR_OCCUPIED_HEATING_SETPOINT, ZclValue::I16(DEFAULT_OCCUPIED_HEATING_SETPOINT));
        self.store.update(ATTR_MIN_HEAT_SETPOINT_LIMIT, ZclValue::I16(DEFAULT_MIN_HEAT_SETPOINT_LIMIT));
        self.store.update(ATTR_MAX_HEAT_SETPOINT_LIMIT, ZclValue::I16(DEFAULT_MAX_HEAT_SETPOINT_LIMIT));
        self.store.update(ATTR_MIN_COOL_SETPOINT_LIMIT, ZclValue::I16(DEFAULT_MIN_COOL_SETPOINT_LIMIT));
        self.store.update(ATTR_MAX_COOL_SETPOINT_LIMIT, ZclValue::I16(DEFAULT_MAX_COOL_SETPOINT_LIMIT));
        self.store.update(ATTR_CONTROL_SEQUENCE_OF_OPERATION, ZclValue::Enum8(CONTROL_SEQUENCE_COOLING_AND_HEATING));
        self.store.update(ATTR_SYSTEM_MODE, ZclValue::Enum8(SYSTEM_MODE_AUTO));
    }
}
