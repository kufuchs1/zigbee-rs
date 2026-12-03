//! Door Lock cluster (0x0101).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs
pub const ATTR_LOCK_STATE: AttributeId = AttributeId(0x0000);
pub const ATTR_LOCK_TYPE: AttributeId = AttributeId(0x0001);
pub const ATTR_ACTUATOR_ENABLED: AttributeId = AttributeId(0x0002);
pub const ATTR_DOOR_STATE: AttributeId = AttributeId(0x0003);
pub const ATTR_DOOR_OPEN_EVENTS: AttributeId = AttributeId(0x0004);
pub const ATTR_DOOR_CLOSED_EVENTS: AttributeId = AttributeId(0x0005);
pub const ATTR_OPEN_PERIOD: AttributeId = AttributeId(0x0006);
pub const ATTR_NUM_LOG_RECORDS_SUPPORTED: AttributeId = AttributeId(0x0010);
pub const ATTR_NUM_TOTAL_USERS_SUPPORTED: AttributeId = AttributeId(0x0011);
pub const ATTR_NUM_PIN_USERS_SUPPORTED: AttributeId = AttributeId(0x0012);
pub const ATTR_NUM_RFID_USERS_SUPPORTED: AttributeId = AttributeId(0x0013);
pub const ATTR_MAX_PIN_CODE_LENGTH: AttributeId = AttributeId(0x0017);
pub const ATTR_MIN_PIN_CODE_LENGTH: AttributeId = AttributeId(0x0018);
pub const ATTR_LANGUAGE: AttributeId = AttributeId(0x0021);
pub const ATTR_AUTO_RELOCK_TIME: AttributeId = AttributeId(0x0023);
pub const ATTR_OPERATING_MODE: AttributeId = AttributeId(0x0025);

// Client-to-server command IDs
pub const CMD_LOCK_DOOR: CommandId = CommandId(0x00);
pub const CMD_UNLOCK_DOOR: CommandId = CommandId(0x01);
pub const CMD_TOGGLE: CommandId = CommandId(0x02);
pub const CMD_UNLOCK_WITH_TIMEOUT: CommandId = CommandId(0x03);
pub const CMD_SET_PIN_CODE: CommandId = CommandId(0x05);
pub const CMD_GET_PIN_CODE: CommandId = CommandId(0x06);
pub const CMD_CLEAR_PIN_CODE: CommandId = CommandId(0x07);
pub const CMD_CLEAR_ALL_PIN_CODES: CommandId = CommandId(0x08);
pub const CMD_SET_USER_STATUS: CommandId = CommandId(0x09);
pub const CMD_GET_USER_STATUS: CommandId = CommandId(0x0A);

// Server-to-client command IDs
pub const CMD_LOCK_DOOR_RSP: CommandId = CommandId(0x00);
pub const CMD_UNLOCK_DOOR_RSP: CommandId = CommandId(0x01);
pub const CMD_TOGGLE_RSP: CommandId = CommandId(0x02);
pub const CMD_OPERATING_EVENT_NOTIFICATION: CommandId = CommandId(0x20);
pub const CMD_PROGRAMMING_EVENT_NOTIFICATION: CommandId = CommandId(0x21);

// LockState values
pub const LOCK_STATE_NOT_FULLY_LOCKED: u8 = 0x00;
pub const LOCK_STATE_LOCKED: u8 = 0x01;
pub const LOCK_STATE_UNLOCKED: u8 = 0x02;
pub const LOCK_STATE_UNDEFINED: u8 = 0xFF;

// LockType values
pub const LOCK_TYPE_DEAD_BOLT: u8 = 0x00;
pub const LOCK_TYPE_MAGNETIC: u8 = 0x01;
pub const LOCK_TYPE_OTHER: u8 = 0x02;
pub const LOCK_TYPE_MORTISE: u8 = 0x03;
pub const LOCK_TYPE_RIM: u8 = 0x04;
pub const LOCK_TYPE_LATCH_BOLT: u8 = 0x05;

// DoorState values
pub const DOOR_STATE_OPEN: u8 = 0x00;
pub const DOOR_STATE_CLOSED: u8 = 0x01;
pub const DOOR_STATE_ERROR_JAMMED: u8 = 0x02;
pub const DOOR_STATE_ERROR_FORCED_OPEN: u8 = 0x03;
pub const DOOR_STATE_ERROR_UNSPECIFIED: u8 = 0x04;
pub const DOOR_STATE_UNDEFINED: u8 = 0xFF;

// OperatingMode values
pub const OPERATING_MODE_NORMAL: u8 = 0x00;
pub const OPERATING_MODE_VACATION: u8 = 0x01;
pub const OPERATING_MODE_PRIVACY: u8 = 0x02;
pub const OPERATING_MODE_NO_RF_LOCK: u8 = 0x03;
pub const OPERATING_MODE_PASSAGE: u8 = 0x04;

/// Command response status: the command succeeded.
const STATUS_SUCCESS: u8 = 0x00;
/// Set PIN Code response status: the PIN table has no room for the user.
const STATUS_MEMORY_FULL: u8 = 0x02;

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 16] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LOCK_STATE,
            ZclDataType::Enum8,
            AttributeAccess::Reportable,
            "LockState",
        ),
        value:      ZclValue::Enum8(LOCK_STATE_UNDEFINED),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_LOCK_TYPE, ZclDataType::Enum8, AttributeAccess::ReadOnly, "LockType"),
        // The constructor replaces it with the lock's own type.
        value:      ZclValue::Enum8(LOCK_TYPE_OTHER),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ACTUATOR_ENABLED,
            ZclDataType::Bool,
            AttributeAccess::ReadOnly,
            "ActuatorEnabled",
        ),
        value:      ZclValue::Bool(true),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_DOOR_STATE,
            ZclDataType::Enum8,
            AttributeAccess::Reportable,
            "DoorState",
        ),
        value:      ZclValue::Enum8(DOOR_STATE_UNDEFINED),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_DOOR_OPEN_EVENTS,
            ZclDataType::U32,
            AttributeAccess::ReadWrite,
            "DoorOpenEvents",
        ),
        value:      ZclValue::U32(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_DOOR_CLOSED_EVENTS,
            ZclDataType::U32,
            AttributeAccess::ReadWrite,
            "DoorClosedEvents",
        ),
        value:      ZclValue::U32(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_OPEN_PERIOD,
            ZclDataType::U16,
            AttributeAccess::ReadWrite,
            "OpenPeriod",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_NUM_LOG_RECORDS_SUPPORTED,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "NumberOfLogRecordsSupported",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_NUM_TOTAL_USERS_SUPPORTED,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "NumberOfTotalUsersSupported",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_NUM_PIN_USERS_SUPPORTED,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "NumberOfPINUsersSupported",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_NUM_RFID_USERS_SUPPORTED,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "NumberOfRFIDUsersSupported",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAX_PIN_CODE_LENGTH,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "MaxPINCodeLength",
        ),
        value:      ZclValue::U8(8),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_PIN_CODE_LENGTH,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "MinPINCodeLength",
        ),
        value:      ZclValue::U8(4),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LANGUAGE,
            ZclDataType::CharString,
            AttributeAccess::ReadWrite,
            "Language",
        ),
        value:      ZclValue::CharString(heapless::Vec::from_array(*b"en")),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_AUTO_RELOCK_TIME,
            ZclDataType::U32,
            AttributeAccess::ReadWrite,
            "AutoRelockTime",
        ),
        value:      ZclValue::U32(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_OPERATING_MODE,
            ZclDataType::Enum8,
            AttributeAccess::ReadWrite,
            "OperatingMode",
        ),
        value:      ZclValue::Enum8(OPERATING_MODE_NORMAL),
    },
];

/// A PIN code entry for a user.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PinEntry {
    /// The PIN code.
    pub pin:       heapless::Vec<u8, 8>,
    /// The user status: 0 available, 1 occupied and enabled, 3 occupied and
    /// disabled.
    pub status:    u8,
    /// The user type: 0 unrestricted, 1 year day, 2 week day, 3 master.
    pub user_type: u8,
}

/// Door Lock cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::door_lock::DoorLockCluster`); the rename belongs to the \
              integration step"
)]
pub struct DoorLockCluster {
    /// Seconds remaining until automatic re-lock (0 = inactive).
    auto_relock_remaining: u32,
    /// The PIN codes by user ID.
    pins:                  heapless::Vec<(u16, PinEntry), 8>,
    /// The cluster's attributes.
    store:                 AttributeStore<16>,
}

impl DoorLockCluster {
    /// Seconds remaining until automatic re-lock (0 = inactive).
    #[inline]
    #[must_use = "the timer is only read"]
    pub const fn auto_relock_remaining(&self) -> u32 { self.auto_relock_remaining }

    /// A response payload holding only `status`.
    const fn build_status_response(status: u8) -> heapless::Vec<u8, 64> { heapless::Vec::from_array([status]) }

    /// Answer Get PIN Code with the user's status, type and code (all zero
    /// for a user without a PIN code).
    fn get_pin_code(&self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        // Payload: user_id(2)
        let (user_id, _) = Self::user_id(payload)?;
        let (status, user_type, pin) = self
            .pins
            .iter()
            .find(|slot| slot.0 == user_id)
            .map_or((0x00, 0x00, [].as_slice()), |slot| (slot.1.status, slot.1.user_type, slot.1.pin.as_slice()));
        // A PIN entry holds at most 8 bytes.
        let pin_len = u8::try_from(pin.len()).map_err(|_too_long| ZclStatus::Failure)?;
        Self::response(&[&user_id.to_le_bytes(), &[status, user_type, pin_len], pin])
    }

    /// Answer Get User Status with the user's status (0, available, for an
    /// unknown user).
    fn get_user_status(&self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        // Payload: user_id(2)
        let (user_id, _) = Self::user_id(payload)?;
        let status = self.pins.iter().find(|slot| slot.0 == user_id).map_or(0x00, |slot| slot.1.status);
        Self::response(&[&user_id.to_le_bytes(), &[status]])
    }

    /// Get current lock state.
    #[inline]
    #[must_use = "the lock state is only read"]
    pub fn lock_state(&self) -> u8 {
        match self.store.get(ATTR_LOCK_STATE) {
            Some(&ZclValue::Enum8(value)) => value,
            _ => LOCK_STATE_UNDEFINED,
        }
    }

    /// A Door Lock cluster of a lock of type `lock_type`.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(lock_type: u8) -> Self {
        let mut store = AttributeStore::from_array(ATTRIBUTES);
        store.update(ATTR_LOCK_TYPE, ZclValue::Enum8(lock_type));
        Self { auto_relock_remaining: 0, pins: heapless::Vec::new(), store }
    }

    /// A response payload of `parts`, one after the other.
    fn response(parts: &[&[u8]]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        let mut resp = heapless::Vec::new();
        for part in parts {
            resp.extend_from_slice(part).map_err(|_full| ZclStatus::InsufficientSpace)?;
        }
        Ok(resp)
    }

    /// Set door state directly.
    #[inline]
    pub fn set_door_state(&mut self, state: u8) { self.store.update(ATTR_DOOR_STATE, ZclValue::Enum8(state)); }

    /// Set lock state directly.
    #[inline]
    pub fn set_lock_state(&mut self, state: u8) { self.store.update(ATTR_LOCK_STATE, ZclValue::Enum8(state)); }

    /// Store or replace the user's PIN code, answering with the status of
    /// Set PIN Code: success, or memory full when the PIN table has no room
    /// for a new user.
    fn set_pin_code(&mut self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        // Payload: user_id(2) + user_status(1) + user_type(1) + pin_len(1) +
        // pin[]
        let (user_id, after_id) = Self::user_id(payload)?;
        let (&[user_status, user_type, pin_len], after_len) =
            after_id.split_first_chunk::<3>().ok_or(ZclStatus::MalformedCommand)?;
        let code = after_len.get(..usize::from(pin_len)).ok_or(ZclStatus::MalformedCommand)?;
        // A code longer than an entry holds is stored empty.
        let entry =
            PinEntry { pin: heapless::Vec::from_slice(code).unwrap_or_default(), status: user_status, user_type };
        let stored = match self.pins.iter_mut().find(|slot| slot.0 == user_id) {
            Some(slot) => {
                slot.1 = entry;
                true
            },
            None => self.pins.push((user_id, entry)).is_ok(),
        };
        Ok(Self::build_status_response(if stored { STATUS_SUCCESS } else { STATUS_MEMORY_FULL }))
    }

    /// Start the auto-relock countdown from the `AutoRelockTime` value.
    fn start_auto_relock_timer(&mut self) {
        let timeout = match self.store.get(ATTR_AUTO_RELOCK_TIME) {
            Some(&ZclValue::U32(value)) => value,
            _ => 0,
        };
        self.auto_relock_remaining = timeout;
    }

    /// Call every 1 second. Decrements the auto-relock timer and locks
    /// the door when it expires.
    #[inline]
    pub fn tick(&mut self) {
        if self.auto_relock_remaining > 0 && self.lock_state() == LOCK_STATE_UNLOCKED {
            self.auto_relock_remaining = self.auto_relock_remaining.saturating_sub(1);
            if self.auto_relock_remaining == 0 {
                self.set_lock_state(LOCK_STATE_LOCKED);
            }
        }
    }

    /// The user ID at the start of `payload` and the bytes after it.
    fn user_id(payload: &[u8]) -> Result<(u16, &[u8]), ZclStatus> {
        let (&user_id, rest) = payload.split_first_chunk::<2>().ok_or(ZclStatus::MalformedCommand)?;
        Ok((u16::from_le_bytes(user_id), rest))
    }
}

impl Cluster for DoorLockCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::DOOR_LOCK }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_array([
            CMD_LOCK_DOOR_RSP.0,
            CMD_UNLOCK_DOOR_RSP.0,
            CMD_TOGGLE_RSP.0,
            CMD_OPERATING_EVENT_NOTIFICATION.0,
            CMD_PROGRAMMING_EVENT_NOTIFICATION.0,
        ])
    }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_LOCK_DOOR => {
                self.set_lock_state(LOCK_STATE_LOCKED);
                Ok(Self::build_status_response(STATUS_SUCCESS))
            },
            CMD_UNLOCK_DOOR => {
                self.set_lock_state(LOCK_STATE_UNLOCKED);
                self.start_auto_relock_timer();
                Ok(Self::build_status_response(STATUS_SUCCESS))
            },
            CMD_TOGGLE => {
                let new_state =
                    if self.lock_state() == LOCK_STATE_LOCKED { LOCK_STATE_UNLOCKED } else { LOCK_STATE_LOCKED };
                self.set_lock_state(new_state);
                if new_state == LOCK_STATE_UNLOCKED {
                    self.start_auto_relock_timer();
                }
                Ok(Self::build_status_response(STATUS_SUCCESS))
            },
            CMD_UNLOCK_WITH_TIMEOUT => {
                if payload.len() < 2 {
                    return Err(ZclStatus::MalformedCommand);
                }
                self.set_lock_state(LOCK_STATE_UNLOCKED);
                self.start_auto_relock_timer();
                Ok(Self::build_status_response(STATUS_SUCCESS))
            },
            CMD_SET_PIN_CODE => self.set_pin_code(payload),
            CMD_GET_PIN_CODE => self.get_pin_code(payload),
            CMD_CLEAR_PIN_CODE => {
                // Payload: user_id(2)
                let (user_id, _) = Self::user_id(payload)?;
                self.pins.retain(|&(id, _)| id != user_id);
                Ok(Self::build_status_response(STATUS_SUCCESS))
            },
            CMD_CLEAR_ALL_PIN_CODES => {
                self.pins.clear();
                Ok(Self::build_status_response(STATUS_SUCCESS))
            },
            CMD_SET_USER_STATUS => {
                // Payload: user_id(2) + status(1)
                let (user_id, rest) = Self::user_id(payload)?;
                let &new_status = rest.first().ok_or(ZclStatus::MalformedCommand)?;
                if let Some(slot) = self.pins.iter_mut().find(|slot| slot.0 == user_id) {
                    slot.1.status = new_status;
                }
                Ok(Self::build_status_response(STATUS_SUCCESS))
            },
            CMD_GET_USER_STATUS => self.get_user_status(payload),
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
            CMD_LOCK_DOOR.0,
            CMD_UNLOCK_DOOR.0,
            CMD_TOGGLE.0,
            CMD_UNLOCK_WITH_TIMEOUT.0,
            CMD_SET_PIN_CODE.0,
            CMD_GET_PIN_CODE.0,
            CMD_CLEAR_PIN_CODE.0,
            CMD_CLEAR_ALL_PIN_CODES.0,
            CMD_SET_USER_STATUS.0,
            CMD_GET_USER_STATUS.0,
        ])
    }

    /// PIN/RFID user codes (`pins`) are a security credential store and
    /// MUST NOT be cleared by a Basic cluster reset (only an explicit,
    /// authorized `ClearAllPINCodes` command may do that). `LockState` and
    /// `DoorState` reflect real physical security state — the former only
    /// ever changes via an explicit Lock/Unlock/Toggle command and the
    /// latter via the door sensor driver — so neither is overwritten here
    /// to avoid ever falsely reporting an unlocked/open state. Only the
    /// writable configuration attributes and the transient auto-relock
    /// timer are reset.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        self.auto_relock_remaining = 0;
        self.store.update(ATTR_DOOR_OPEN_EVENTS, ZclValue::U32(0));
        self.store.update(ATTR_DOOR_CLOSED_EVENTS, ZclValue::U32(0));
        self.store.update(ATTR_OPEN_PERIOD, ZclValue::U16(0));
        self.store.update(ATTR_LANGUAGE, ZclValue::CharString(heapless::Vec::from_array(*b"en")));
        self.store.update(ATTR_AUTO_RELOCK_TIME, ZclValue::U32(0));
        self.store.update(ATTR_OPERATING_MODE, ZclValue::Enum8(OPERATING_MODE_NORMAL));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_preserves_pin_codes_and_lock_state_but_clears_config_and_timer() {
        let mut cluster = DoorLockCluster::new(LOCK_TYPE_DEAD_BOLT);
        assert_eq!(
            cluster.handle_command(CMD_SET_PIN_CODE, &[0x01, 0x00, 0x01, 0x00, 0x04, 1, 2, 3, 4]).as_deref(),
            Ok(&[STATUS_SUCCESS][..])
        );
        assert_eq!(cluster.attributes_mut().set(ATTR_AUTO_RELOCK_TIME, ZclValue::U32(60)), Ok(()));
        assert_eq!(cluster.handle_command(CMD_UNLOCK_DOOR, &[]).as_deref(), Ok(&[STATUS_SUCCESS][..]));
        assert_eq!(cluster.attributes_mut().set(ATTR_OPEN_PERIOD, ZclValue::U16(30)), Ok(()));
        assert_eq!(cluster.lock_state(), LOCK_STATE_UNLOCKED);
        assert_eq!(cluster.auto_relock_remaining(), 60);

        Cluster::reset_to_factory_defaults(&mut cluster);

        // Security-sensitive state survives the reset.
        assert_eq!(cluster.lock_state(), LOCK_STATE_UNLOCKED);
        // user_id(2) + status(1) + user_type(1) + pin_len(1) + pin(4): the
        // code is not cleared.
        assert_eq!(
            cluster.handle_command(CMD_GET_PIN_CODE, &[0x01, 0x00]).as_deref(),
            Ok(&[0x01, 0x00, 0x01, 0x00, 0x04, 1, 2, 3, 4][..])
        );

        // Transient/config state is reset.
        assert_eq!(cluster.auto_relock_remaining(), 0);
        assert_eq!(cluster.attributes().get(ATTR_OPEN_PERIOD), Some(&ZclValue::U16(0)));
        assert_eq!(cluster.attributes().get(ATTR_AUTO_RELOCK_TIME), Some(&ZclValue::U32(0)));
    }
}
