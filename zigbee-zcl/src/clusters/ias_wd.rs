//! IAS WD (Warning Devices) cluster (0x0502).
//!
//! Controls sirens and strobes. Supports `StartWarning` (with duration
//! clamped to `MaxDuration`) and `Squawk` commands.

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
pub const ATTR_MAX_DURATION: AttributeId = AttributeId(0x0000);

// Command IDs (client → server)
pub const CMD_START_WARNING: CommandId = CommandId(0x00);
pub const CMD_SQUAWK: CommandId = CommandId(0x01);

// Warning mode values (bits 7-4 of warning_info)
pub const WARNING_MODE_STOP: u8 = 0;
pub const WARNING_MODE_BURGLAR: u8 = 1;
pub const WARNING_MODE_FIRE: u8 = 2;
pub const WARNING_MODE_EMERGENCY: u8 = 3;
pub const WARNING_MODE_POLICE_PANIC: u8 = 4;
pub const WARNING_MODE_FIRE_PANIC: u8 = 5;
pub const WARNING_MODE_EMERGENCY_PANIC: u8 = 6;

// Strobe values (bits 3-2 of warning_info)
pub const STROBE_NO_STROBE: u8 = 0;
pub const STROBE_USE_STROBE: u8 = 1;

// Siren level values (bits 1-0 of warning_info)
pub const SIREN_LEVEL_LOW: u8 = 0;
pub const SIREN_LEVEL_MEDIUM: u8 = 1;
pub const SIREN_LEVEL_HIGH: u8 = 2;
pub const SIREN_LEVEL_VERY_HIGH: u8 = 3;

// Squawk mode values (bits 7-4 of squawk_info)
pub const SQUAWK_MODE_SYSTEM_ARMED: u8 = 0;
pub const SQUAWK_MODE_SYSTEM_DISARMED: u8 = 1;

/// IAS WD cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "every cluster server is named `<Cluster>Cluster` and other packages name most of them; the rename of the \
              family belongs to the integration step"
)]
pub struct IasWdCluster {
    /// The cluster's attributes.
    store:            AttributeStore<1>,
    /// Current warning duration in seconds.
    warning_duration: u16,
    /// Current warning mode (0 = stopped).
    warning_mode:     u8,
}

impl Default for IasWdCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl IasWdCluster {
    /// `MaxDuration`, the longest warning in seconds.
    fn get_max_duration(&self) -> u16 {
        match self.store.get(ATTR_MAX_DURATION) {
            Some(&ZclValue::U16(value)) => value,
            _ => 240,
        }
    }

    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new() -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(ATTR_MAX_DURATION, ZclDataType::U16, AttributeAccess::ReadWrite, "MaxDuration"),
            ZclValue::U16(240),
        );
        Self { store, warning_duration: 0, warning_mode: 0 }
    }

    /// Programmatically trigger a squawk.
    #[inline]
    pub const fn squawk(&mut self, _mode: u8, _strobe: bool, _level: u8) {}

    /// Programmatically start a warning.
    #[inline]
    pub fn start_warning(&mut self, mode: u8, _strobe: bool, _level: u8, duration: u16) {
        let max = self.get_max_duration();
        self.warning_mode = mode;
        self.warning_duration = duration.min(max);
    }

    /// Current warning duration in seconds.
    #[inline]
    #[must_use = "the state is only read"]
    pub const fn warning_duration(&self) -> u16 { self.warning_duration }

    /// Current warning mode (0 = stopped).
    #[inline]
    #[must_use = "the state is only read"]
    pub const fn warning_mode(&self) -> u8 { self.warning_mode }
}

impl Cluster for IasWdCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId(0x0502) }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_START_WARNING => {
                // payload[3] = strobe_duty_cycle, payload[4] = strobe_level
                // (acknowledged)
                let &[warning_info, duration_low, duration_high, _, _, ..] = payload else {
                    return Err(ZclStatus::MalformedCommand);
                };
                let mode = (warning_info >> 4) & 0x0F;
                let strobe = ((warning_info >> 2) & 0x03) != 0;
                let level = warning_info & 0x03;
                let duration = u16::from_le_bytes([duration_low, duration_high]);
                self.start_warning(mode, strobe, level, duration);
                Ok(heapless::Vec::new())
            },
            CMD_SQUAWK => {
                let Some(&squawk_info) = payload.first() else {
                    return Err(ZclStatus::MalformedCommand);
                };
                let mode = (squawk_info >> 4) & 0x0F;
                let strobe = ((squawk_info >> 3) & 0x01) != 0;
                let level = squawk_info & 0x03;
                self.squawk(mode, strobe, level);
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
        heapless::Vec::from_slice(&[CMD_START_WARNING.0, CMD_SQUAWK.0]).unwrap_or_default()
    }

    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        self.store.update(ATTR_MAX_DURATION, ZclValue::U16(240));
        self.warning_mode = 0;
        self.warning_duration = 0;
    }
}
