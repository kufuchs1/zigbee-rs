//! IAS Zone cluster (0x0500).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute,
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole, register},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs
pub const ATTR_ZONE_STATE: AttributeId = AttributeId(0x0000);
pub const ATTR_ZONE_TYPE: AttributeId = AttributeId(0x0001);
pub const ATTR_ZONE_STATUS: AttributeId = AttributeId(0x0002);
pub const ATTR_IAS_CIE_ADDRESS: AttributeId = AttributeId(0x0010);
pub const ATTR_ZONE_ID: AttributeId = AttributeId(0x0011);
pub const ATTR_NUM_ZONE_SENSITIVITY_LEVELS: AttributeId = AttributeId(0x0012);
pub const ATTR_CURRENT_ZONE_SENSITIVITY_LEVEL: AttributeId = AttributeId(0x0013);

// Zone state values
pub const ZONE_STATE_NOT_ENROLLED: u8 = 0x00;
pub const ZONE_STATE_ENROLLED: u8 = 0x01;

// Zone type values
pub const ZONE_TYPE_STANDARD_CIE: u16 = 0x0000;
pub const ZONE_TYPE_MOTION_SENSOR: u16 = 0x000D;
pub const ZONE_TYPE_CONTACT_SWITCH: u16 = 0x0015;
pub const ZONE_TYPE_FIRE_SENSOR: u16 = 0x0028;
pub const ZONE_TYPE_WATER_SENSOR: u16 = 0x002A;
pub const ZONE_TYPE_CO_SENSOR: u16 = 0x002B;
pub const ZONE_TYPE_PERSONAL_EMERGENCY: u16 = 0x002C;
pub const ZONE_TYPE_VIBRATION_SENSOR: u16 = 0x002D;
pub const ZONE_TYPE_REMOTE_CONTROL: u16 = 0x010F;
pub const ZONE_TYPE_KEY_FOB: u16 = 0x0115;
pub const ZONE_TYPE_KEYPAD: u16 = 0x021D;
pub const ZONE_TYPE_STANDARD_WARNING: u16 = 0x0225;

// Command IDs (client to server)
pub const CMD_ZONE_ENROLL_RESPONSE: CommandId = CommandId(0x00);
pub const CMD_INITIATE_NORMAL_OP_MODE: CommandId = CommandId(0x01);
pub const CMD_INITIATE_TEST_MODE: CommandId = CommandId(0x02);

// Command IDs (server to client)
pub const CMD_ZONE_STATUS_CHANGE_NOTIFICATION: CommandId = CommandId(0x00);
pub const CMD_ZONE_ENROLL_REQUEST: CommandId = CommandId(0x01);

/// IAS Zone cluster implementation.
pub struct Server {
    /// The cluster's attributes.
    store: attribute::Store<10>,
}

impl Server {
    /// Build a Zone Enroll Request (command ID 0x01, server → client).
    /// Returns the payload bytes: zone type (2 octets) and manufacturer code
    /// (2 octets). The device sends this to CIE to request enrollment.
    #[inline]
    #[must_use = "the payload is only built"]
    pub fn build_zone_enroll_request(&self, manufacturer_code: u16) -> heapless::Vec<u8, 4> {
        let zone_type = match self.store.get(ATTR_ZONE_TYPE) {
            Some(&ZclValue::Enum16(value)) => value,
            _ => 0,
        };
        let [type_low, type_high] = zone_type.to_le_bytes();
        let [code_low, code_high] = manufacturer_code.to_le_bytes();
        heapless::Vec::from_array([type_low, type_high, code_low, code_high])
    }

    /// Build a Zone Status Change Notification (command ID 0x00, server →
    /// client). Returns the payload bytes: zone status (2 octets), extended
    /// status (1 octet, 0), zone ID (1 octet) and delay (2 octets, 0).
    #[inline]
    #[must_use = "the payload is only built"]
    pub fn build_zone_status_change_notification(&self) -> heapless::Vec<u8, 6> {
        let [status_low, status_high] = self.get_zone_status().to_le_bytes();
        heapless::Vec::from_array([status_low, status_high, 0x00, self.get_zone_id(), 0x00, 0x00])
    }

    /// Get the CIE IEEE address.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn get_cie_address(&self) -> u64 {
        match self.store.get(ATTR_IAS_CIE_ADDRESS) {
            Some(&ZclValue::IeeeAddr(value)) => value,
            _ => 0,
        }
    }

    /// Read the current zone ID from the attribute store.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn get_zone_id(&self) -> u8 {
        match self.store.get(ATTR_ZONE_ID) {
            Some(&ZclValue::U8(value)) => value,
            _ => 0xFF,
        }
    }

    /// Read the current zone status from the attribute store.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn get_zone_status(&self) -> u16 {
        match self.store.get(ATTR_ZONE_STATUS) {
            Some(&ZclValue::Bitmap16(value)) => value,
            _ => 0,
        }
    }

    /// Process a Zone Enroll Response, accepting it only from the CIE whose
    /// address is in `IAS_CIE_Address`. Returns `Err(Failure)` and leaves the
    /// enrollment state untouched otherwise.
    ///
    /// # Errors
    ///
    /// `Failure` when `src_ieee` is not the CIE, `MalformedCommand` for a
    /// short payload.
    #[inline]
    pub fn handle_enroll_response_from(&mut self, src_ieee: u64, payload: &[u8]) -> Result<(), ZclStatus> {
        if !self.is_from_cie(src_ieee) {
            return Err(ZclStatus::Failure);
        }
        self.handle_command(CMD_ZONE_ENROLL_RESPONSE, payload).map(|_| ())
    }

    /// Check if the zone is enrolled.
    #[inline]
    #[must_use = "the state is only read"]
    pub fn is_enrolled(&self) -> bool {
        matches!(self.store.get(ATTR_ZONE_STATE), Some(&ZclValue::Enum8(ZONE_STATE_ENROLLED)))
    }

    /// Whether `src_ieee` is the enrolled CIE (`IAS_CIE_Address`).
    ///
    /// Only the CIE may enroll the zone: the dispatcher SHOULD call
    /// [`Self::handle_enroll_response_from`] (or check this first) instead of
    /// passing a Zone Enroll Response from any source to `handle_command`.
    #[inline]
    #[must_use = "the state is only read"]
    pub fn is_from_cie(&self, src_ieee: u64) -> bool {
        let cie = self.get_cie_address();
        cie != 0 && cie != u64::MAX && cie == src_ieee
    }

    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(zone_type: u16) -> Self {
        let mut store = attribute::Store::new();
        register(
            &mut store,
            attribute::Definition::new(ATTR_ZONE_STATE, ZclDataType::Enum8, attribute::Access::ReadOnly, "ZoneState"),
            ZclValue::Enum8(ZONE_STATE_NOT_ENROLLED),
        );
        register(
            &mut store,
            attribute::Definition::new(ATTR_ZONE_TYPE, ZclDataType::Enum16, attribute::Access::ReadOnly, "ZoneType"),
            ZclValue::Enum16(zone_type),
        );
        register(
            &mut store,
            attribute::Definition::new(
                ATTR_ZONE_STATUS,
                ZclDataType::Bitmap16,
                attribute::Access::ReadOnly,
                "ZoneStatus",
            ),
            ZclValue::Bitmap16(0),
        );
        register(
            &mut store,
            attribute::Definition::new(
                ATTR_IAS_CIE_ADDRESS,
                ZclDataType::IeeeAddr,
                attribute::Access::ReadWrite,
                "IAS_CIE_Address",
            ),
            ZclValue::IeeeAddr(0),
        );
        register(
            &mut store,
            attribute::Definition::new(ATTR_ZONE_ID, ZclDataType::U8, attribute::Access::ReadOnly, "ZoneID"),
            ZclValue::U8(0xFF),
        );
        register(
            &mut store,
            attribute::Definition::new(
                ATTR_NUM_ZONE_SENSITIVITY_LEVELS,
                ZclDataType::U8,
                attribute::Access::ReadOnly,
                "NumberOfZoneSensitivityLevelsSupported",
            ),
            ZclValue::U8(2),
        );
        register(
            &mut store,
            attribute::Definition::new(
                ATTR_CURRENT_ZONE_SENSITIVITY_LEVEL,
                ZclDataType::U8,
                attribute::Access::ReadWrite,
                "CurrentZoneSensitivityLevel",
            ),
            ZclValue::U8(0),
        );
        Self { store }
    }

    /// Whether the zone supports sensitivity `level`.
    fn sensitivity_supported(&self, level: u8) -> bool {
        match self.store.get(ATTR_NUM_ZONE_SENSITIVITY_LEVELS) {
            Some(&ZclValue::U8(levels)) => level < levels,
            _ => level == 0,
        }
    }

    /// Set the CIE IEEE address (written by the CIE during enrollment setup).
    #[inline]
    pub fn set_cie_address(&mut self, ieee: u64) { self.store.update(ATTR_IAS_CIE_ADDRESS, ZclValue::IeeeAddr(ieee)); }

    /// Update zone status bits.
    #[inline]
    pub fn set_zone_status(&mut self, status: u16) { self.store.update(ATTR_ZONE_STATUS, ZclValue::Bitmap16(status)); }
}

impl AttributeStoreMutAccess for Server {
    #[inline]
    fn find(&self, id: AttributeId) -> Option<&attribute::Definition> { AttributeStoreAccess::find(&self.store, id) }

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
            (ATTR_CURRENT_ZONE_SENSITIVITY_LEVEL, &ZclValue::U8(level)) if !self.sensitivity_supported(level) => {
                Err(ZclStatus::InvalidValue)
            },
            _ => Ok(()),
        }
    }
}

impl Cluster for Server {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { self }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::IAS_ZONE }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_slice(&[CMD_ZONE_STATUS_CHANGE_NOTIFICATION.0, CMD_ZONE_ENROLL_REQUEST.0])
            .unwrap_or_default()
    }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_ZONE_ENROLL_RESPONSE => {
                let &[code, assigned_zone_id, ..] = payload else {
                    return Err(ZclStatus::MalformedCommand);
                };
                // Success (0x00) enrolls with the given ZoneID; any other
                // code (not supported / no enroll permit / too many zones)
                // leaves the zone un-enrolled (ZCL r8 §8.2.2.3.1).
                let (state, zone_id) = if code == 0x00 {
                    (ZONE_STATE_ENROLLED, assigned_zone_id)
                } else {
                    (ZONE_STATE_NOT_ENROLLED, 0xFF)
                };
                self.store.update(ATTR_ZONE_STATE, ZclValue::Enum8(state));
                self.store.update(ATTR_ZONE_ID, ZclValue::U8(zone_id));
                Ok(heapless::Vec::new())
            },
            CMD_INITIATE_NORMAL_OP_MODE => Ok(heapless::Vec::new()),
            CMD_INITIATE_TEST_MODE => {
                // Payload: test mode duration (u8) + current zone sensitivity
                // level (u8)
                let &[_test_mode_duration, level, ..] = payload else {
                    return Err(ZclStatus::MalformedCommand);
                };
                // Only supported sensitivity levels are applied; an
                // unsupported level keeps the current one.
                if self.sensitivity_supported(level) {
                    self.store.update(ATTR_CURRENT_ZONE_SENSITIVITY_LEVEL, ZclValue::U8(level));
                }
                Ok(heapless::Vec::new())
            },
            _ => Err(ZclStatus::UnsupClusterCommand),
        }
    }

    #[inline]
    fn handle_command_from(
        &mut self,
        src_ieee: Option<u64>,
        cmd_id: CommandId,
        payload: &[u8],
    ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        if cmd_id == CMD_ZONE_ENROLL_RESPONSE {
            // Only the CIE may enroll the zone.
            let sender = src_ieee.ok_or(ZclStatus::Failure)?;
            return self.handle_enroll_response_from(sender, payload).map(|()| heapless::Vec::new());
        }
        self.handle_command(cmd_id, payload)
    }

    #[inline]
    fn received_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_slice(&[
            CMD_ZONE_ENROLL_RESPONSE.0,
            CMD_INITIATE_NORMAL_OP_MODE.0,
            CMD_INITIATE_TEST_MODE.0,
        ])
        .unwrap_or_default()
    }

    /// `ZoneState`/`ZoneID`/`IAS_CIE_Address` describe the CIE enrollment
    /// relationship — analogous to a binding — and MUST NOT be cleared by a
    /// Basic cluster reset; only a full BDB factory reset (which also
    /// leaves the network) may un-enroll the zone. `ZoneStatus` is a live
    /// alarm-condition reading fed by the driver via `set_zone_status`, and
    /// `ZoneType` is a physical-capability constructor parameter.
    /// `CurrentZoneSensitivityLevel` is the only attribute reset here.
    #[inline]
    fn reset_to_factory_defaults(&mut self) { self.store.update(ATTR_CURRENT_ZONE_SENSITIVITY_LEVEL, ZclValue::U8(0)); }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The CIE's IEEE address.
    const CIE: u64 = 0x00AA_BBCC_DDEE_FF01;
    /// Another node's IEEE address.
    const OTHER: u64 = 0x00AA_BBCC_DDEE_FF02;
    /// The response of a command that has none.
    const ACCEPTED: Result<heapless::Vec<u8, 64>, ZclStatus> = Ok(heapless::Vec::new());

    /// `ZoneState` and `ZoneID` of `zone`.
    fn state(zone: &Server) -> (Option<&ZclValue>, Option<&ZclValue>) {
        (zone.attributes().get(ATTR_ZONE_STATE), zone.attributes().get(ATTR_ZONE_ID))
    }

    /// ZCL 8.2.2.2.1.3 (`ZoneType`): Personal Emergency Device is 0x002C,
    /// Vibration/Movement Sensor 0x002D (faronov/zigbee-rs #105).
    #[test]
    fn zone_types_have_the_zcl_values() {
        assert_eq!(ZONE_TYPE_PERSONAL_EMERGENCY, 0x002C);
        assert_eq!(ZONE_TYPE_VIBRATION_SENSOR, 0x002D);
        let zone = Server::new(ZONE_TYPE_PERSONAL_EMERGENCY);
        assert_eq!(zone.attributes().get(ATTR_ZONE_TYPE), Some(&ZclValue::Enum16(0x002C)));
    }

    #[test]
    fn enroll_response_is_accepted_only_from_the_cie() {
        let mut zone = Server::new(ZONE_TYPE_CONTACT_SWITCH);
        // No CIE address configured yet.
        assert_eq!(zone.handle_enroll_response_from(CIE, &[0, 7]), Err(ZclStatus::Failure));
        zone.set_cie_address(CIE);
        assert_eq!(zone.handle_enroll_response_from(OTHER, &[0, 7]), Err(ZclStatus::Failure));
        assert!(!zone.is_enrolled());
        assert_eq!(zone.handle_enroll_response_from(CIE, &[0, 7]), Ok(()));
        assert!(zone.is_enrolled());
        assert_eq!(zone.get_zone_id(), 7);
    }

    /// The dispatcher-facing `handle_command_from` gates Zone Enroll
    /// Response on the CIE through `dyn Cluster`, and passes other commands
    /// through unchanged.
    #[test]
    fn dyn_dispatch_enrolls_only_from_the_cie() {
        let mut zone = Server::new(ZONE_TYPE_CONTACT_SWITCH);
        zone.set_cie_address(CIE);
        let cluster: &mut dyn Cluster = &mut zone;
        assert_eq!(cluster.handle_command_from(None, CMD_ZONE_ENROLL_RESPONSE, &[0, 7]), Err(ZclStatus::Failure));
        assert_eq!(
            cluster.handle_command_from(Some(OTHER), CMD_ZONE_ENROLL_RESPONSE, &[0, 7]),
            Err(ZclStatus::Failure)
        );
        assert_eq!(cluster.handle_command_from(None, CMD_INITIATE_NORMAL_OP_MODE, &[]), ACCEPTED);
        assert!(!zone.is_enrolled());
        let from_cie: &mut dyn Cluster = &mut zone;
        assert_eq!(from_cie.handle_command_from(Some(CIE), CMD_ZONE_ENROLL_RESPONSE, &[0, 7]), ACCEPTED);
        assert!(zone.is_enrolled());
    }

    #[test]
    fn failed_enroll_response_unenrolls() {
        let mut zone = Server::new(ZONE_TYPE_CONTACT_SWITCH);
        assert_eq!(zone.handle_command(CMD_ZONE_ENROLL_RESPONSE, &[0, 7]), ACCEPTED);
        assert!(zone.is_enrolled());
        assert_eq!(zone.handle_command(CMD_ZONE_ENROLL_RESPONSE, &[0x02, 9]), ACCEPTED);
        assert_eq!(state(&zone), (Some(&ZclValue::Enum8(ZONE_STATE_NOT_ENROLLED)), Some(&ZclValue::U8(0xFF))));
    }

    #[test]
    fn sensitivity_level_is_limited_to_supported_levels() {
        let mut zone = Server::new(ZONE_TYPE_MOTION_SENSOR);
        // Default: 2 levels supported (0, 1).
        assert_eq!(zone.handle_command(CMD_INITIATE_TEST_MODE, &[10, 5]), ACCEPTED);
        assert_eq!(zone.attributes().get(ATTR_CURRENT_ZONE_SENSITIVITY_LEVEL), Some(&ZclValue::U8(0)));
        assert_eq!(zone.handle_command(CMD_INITIATE_TEST_MODE, &[10, 1]), ACCEPTED);
        assert_eq!(zone.attributes().get(ATTR_CURRENT_ZONE_SENSITIVITY_LEVEL), Some(&ZclValue::U8(1)));
        assert_eq!(
            zone.attributes_mut().set(ATTR_CURRENT_ZONE_SENSITIVITY_LEVEL, ZclValue::U8(2)),
            Err(ZclStatus::InvalidValue)
        );
        assert_eq!(zone.attributes_mut().set(ATTR_CURRENT_ZONE_SENSITIVITY_LEVEL, ZclValue::U8(0)), Ok(()));
    }

    #[test]
    fn payloads_carry_the_zone_state() {
        let mut zone = Server::new(ZONE_TYPE_CONTACT_SWITCH);
        assert_eq!(zone.build_zone_enroll_request(0x1234).as_slice(), &[0x15, 0x00, 0x34, 0x12]);
        zone.set_zone_status(0x0102);
        assert_eq!(zone.handle_command(CMD_ZONE_ENROLL_RESPONSE, &[0, 7]), ACCEPTED);
        assert_eq!(zone.build_zone_status_change_notification().as_slice(), &[0x02, 0x01, 0x00, 7, 0x00, 0x00]);
    }
}
