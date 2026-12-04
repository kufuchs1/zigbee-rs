//! Groups cluster (0x0004).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute,
    clusters::{
        AttributeStoreAccess,
        AttributeStoreMutAccess,
        Cluster,
        ClusterRole,
        append,
        register,
        response,
        status_byte,
    },
    data_types::{ZclDataType, ZclValue},
};
use core::mem;

// Attribute IDs
pub const ATTR_NAME_SUPPORT: AttributeId = AttributeId(0x0000);

// Command IDs (client to server)
pub const CMD_ADD_GROUP: CommandId = CommandId(0x00);
pub const CMD_VIEW_GROUP: CommandId = CommandId(0x01);
pub const CMD_GET_GROUP_MEMBERSHIP: CommandId = CommandId(0x02);
pub const CMD_REMOVE_GROUP: CommandId = CommandId(0x03);
pub const CMD_REMOVE_ALL_GROUPS: CommandId = CommandId(0x04);
pub const CMD_ADD_GROUP_IF_IDENTIFYING: CommandId = CommandId(0x05);

// Response command IDs (server to client)
pub const CMD_ADD_GROUP_RESPONSE: CommandId = CommandId(0x00);
pub const CMD_VIEW_GROUP_RESPONSE: CommandId = CommandId(0x01);
pub const CMD_GET_GROUP_MEMBERSHIP_RESPONSE: CommandId = CommandId(0x02);
pub const CMD_REMOVE_GROUP_RESPONSE: CommandId = CommandId(0x03);

/// Maximum number of groups a device can belong to.
pub const MAX_GROUPS: usize = 16;

/// Actions that the Groups cluster triggers for the APS group table.
/// The runtime or application should apply these to the APS layer.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum GroupAction {
    /// Group was added — call APSME-ADD-GROUP.
    Added(u16),
    /// No APS action needed.
    None,
    /// Group was removed — call APSME-REMOVE-GROUP.
    Removed(u16),
    /// All groups removed — call APSME-REMOVE-ALL-GROUPS.
    RemovedAll,
}

/// Groups cluster implementation.
pub struct Server {
    /// List of group IDs this endpoint belongs to.
    groups:      heapless::Vec<u16, MAX_GROUPS>,
    /// Last group action — consumed by runtime to sync APS group table.
    last_action: GroupAction,
    /// The cluster's attributes.
    store:       attribute::Store<4>,
}

impl Default for Server {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl Server {
    /// Add `group_id` to the endpoint's groups and record the APS action;
    /// returns the status of the Add Group Response.
    fn add_group(&mut self, group_id: u16) -> u8 {
        let status = self.add_group_external(group_id);
        self.last_action =
            if status == status_byte(ZclStatus::Success) { GroupAction::Added(group_id) } else { GroupAction::None };
        status
    }

    /// Add a group externally (called by runtime for `AddGroupIfIdentifying`).
    /// Does not trigger `GroupAction` — caller is responsible for APS table
    /// sync.
    #[inline]
    pub fn add_group_external(&mut self, group_id: u16) -> u8 {
        if !valid_group_id(group_id) {
            return status_byte(ZclStatus::InvalidValue);
        }
        if self.groups.contains(&group_id) {
            return status_byte(ZclStatus::DuplicateExists);
        }
        match self.groups.push(group_id) {
            Ok(()) => status_byte(ZclStatus::Success),
            Err(_full) => status_byte(ZclStatus::InsufficientSpace),
        }
    }

    /// The Get Group Membership Response to the request `payload`: the
    /// remaining capacity and the requested groups this endpoint belongs to
    /// (every group for an empty request or a zero group count).
    fn group_membership(&self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        let capacity = u8::try_from(MAX_GROUPS.saturating_sub(self.groups.len())).unwrap_or(u8::MAX);
        let mut matched: heapless::Vec<u16, MAX_GROUPS> = heapless::Vec::new();
        match payload.split_first() {
            Some((&count, list)) if count != 0 => {
                let (requested, _) = list.as_chunks::<2>();
                for &request in requested.iter().take(usize::from(count)) {
                    let group_id = u16::from_le_bytes(request);
                    if self.groups.contains(&group_id) && matched.push(group_id).is_err() {
                        break;
                    }
                }
            },
            _ => matched.clone_from(&self.groups),
        }
        let mut rsp = response(&[capacity, u8::try_from(matched.len()).unwrap_or(u8::MAX)])?;
        for group_id in matched {
            append(&mut rsp, &group_id.to_le_bytes())?;
        }
        Ok(rsp)
    }

    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new() -> Self {
        let mut store = attribute::Store::new();
        register(
            &mut store,
            attribute::Definition::new(
                ATTR_NAME_SUPPORT,
                ZclDataType::Bitmap8,
                attribute::Access::ReadOnly,
                "NameSupport",
            ),
            ZclValue::Bitmap8(0x00), // Group names not supported
        );
        Self { groups: heapless::Vec::new(), last_action: GroupAction::None, store }
    }

    /// Remove `group_id` from the endpoint's groups and record the APS
    /// action; returns the status of the Remove Group Response.
    fn remove_group(&mut self, group_id: u16) -> u8 {
        if !valid_group_id(group_id) {
            self.last_action = GroupAction::None;
            return status_byte(ZclStatus::InvalidValue);
        }
        if let Some(pos) = self.groups.iter().position(|&member| member == group_id) {
            self.groups.swap_remove(pos);
            self.last_action = GroupAction::Removed(group_id);
            status_byte(ZclStatus::Success)
        } else {
            self.last_action = GroupAction::None;
            status_byte(ZclStatus::NotFound)
        }
    }

    /// Take the last group action (consumed once).
    #[inline]
    pub const fn take_action(&mut self) -> GroupAction { mem::replace(&mut self.last_action, GroupAction::None) }
}

impl Cluster for Server {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::GROUPS }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_slice(&[0x00, 0x01, 0x02, 0x03]).unwrap_or_default()
    }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_ADD_GROUP => {
                let group_id = group_id_of(payload)?;
                let status = self.add_group(group_id);
                let [low, high] = group_id.to_le_bytes();
                response(&[status, low, high])
            },
            CMD_VIEW_GROUP => {
                let group_id = group_id_of(payload)?;
                let status = if !valid_group_id(group_id) {
                    ZclStatus::InvalidValue
                } else if self.groups.contains(&group_id) {
                    ZclStatus::Success
                } else {
                    ZclStatus::NotFound
                };
                let [low, high] = group_id.to_le_bytes();
                // An empty group name follows the group ID.
                response(&[status_byte(status), low, high, 0])
            },
            CMD_GET_GROUP_MEMBERSHIP => self.group_membership(payload),
            CMD_REMOVE_GROUP => {
                let group_id = group_id_of(payload)?;
                let status = self.remove_group(group_id);
                let [low, high] = group_id.to_le_bytes();
                response(&[status, low, high])
            },
            CMD_REMOVE_ALL_GROUPS => {
                self.groups.clear();
                self.last_action = GroupAction::RemovedAll;
                Ok(heapless::Vec::new())
            },
            CMD_ADD_GROUP_IF_IDENTIFYING => {
                // Don't add to cluster's internal group list here.
                // The runtime handles this: checks IdentifyTime > 0, then adds
                // to both APS group table AND calls add_group_external().
                // This avoids state mismatch where cluster list has groups
                // that the APS table doesn't (when IdentifyTime == 0).
                group_id_of(payload)?;
                // No response for this command per ZCL spec
                self.last_action = GroupAction::None;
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
        heapless::Vec::from_slice(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05]).unwrap_or_default()
    }

    /// `NameSupport` is read-only, and group membership mirrors the APS
    /// group table, which a Basic cluster reset MUST NOT touch (that is the
    /// job of the full BDB factory-reset procedure). Deliberate no-op.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {}
}

/// Group IDs outside 0x0001..=0xFFF7 are invalid (ZCL r8 §3.6.2.3) and are
/// answered with `INVALID_VALUE`.
#[inline]
#[must_use = "the check is only computed"]
pub const fn valid_group_id(group_id: u16) -> bool { (0x0001..=0xFFF7).contains(&group_id) }

/// The group ID a command `payload` starts with.
const fn group_id_of(payload: &[u8]) -> Result<u16, ZclStatus> {
    payload.first_chunk::<2>().map(const |&group_id| u16::from_le_bytes(group_id)).ok_or(ZclStatus::MalformedCommand)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The group ID range and the group ID field, checked at compile time.
    const _: () = {
        assert!(!valid_group_id(0x0000) && valid_group_id(0x0001), "the range starts elsewhere");
        assert!(valid_group_id(0xFFF7) && !valid_group_id(0xFFF8), "the range ends elsewhere");
        assert!(matches!(group_id_of(&[0x34, 0x12, 0x00]), Ok(0x1234)), "the group ID is read differently");
        assert!(matches!(group_id_of(&[0x34]), Err(ZclStatus::MalformedCommand)), "a short payload is accepted");
    };

    #[test]
    fn group_ids_outside_valid_range_are_invalid_value() {
        let mut groups = Server::new();
        let invalid_value = Ok(Some(status_byte(ZclStatus::InvalidValue)));
        for group_id in [0x0000_u16, 0xFFF8, 0xFFFF] {
            let payload = group_id.to_le_bytes();
            for cmd in [CMD_ADD_GROUP, CMD_VIEW_GROUP, CMD_REMOVE_GROUP] {
                let status = groups.handle_command(cmd, &payload).map(|rsp| rsp.first().copied());
                assert_eq!(status, invalid_value, "{cmd:?} {group_id:#x}");
            }
            assert!(matches!(groups.take_action(), GroupAction::None));
            assert_eq!(groups.add_group_external(group_id), status_byte(ZclStatus::InvalidValue));
        }
        for group_id in [0x0001_u16, 0xFFF7] {
            let status = groups.handle_command(CMD_ADD_GROUP, &group_id.to_le_bytes()).map(|rsp| rsp.first().copied());
            assert_eq!(status, Ok(Some(status_byte(ZclStatus::Success))));
        }
    }

    #[test]
    fn name_support_is_a_bitmap8() {
        let groups = Server::new();
        assert_eq!(groups.attributes().find(ATTR_NAME_SUPPORT).map(|def| def.data_type), Some(ZclDataType::Bitmap8));
        assert_eq!(groups.attributes().get(ATTR_NAME_SUPPORT), Some(&ZclValue::Bitmap8(0)));
    }

    #[test]
    fn group_membership_lists_all_or_the_requested_groups() {
        let mut groups = Server::new();
        for group_id in [0x0001_u16, 0x0002, 0x0003] {
            assert_eq!(groups.add_group_external(group_id), status_byte(ZclStatus::Success));
        }
        let all = groups.handle_command(CMD_GET_GROUP_MEMBERSHIP, &[0]);
        assert_eq!(all.as_deref(), Ok(&[13, 3, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00][..]));
        let empty_request = groups.handle_command(CMD_GET_GROUP_MEMBERSHIP, &[]);
        assert_eq!(empty_request, all);
        // Two of the three requested groups; the trailing odd byte is ignored.
        let requested = groups.handle_command(CMD_GET_GROUP_MEMBERSHIP, &[3, 0x03, 0x00, 0x09, 0x00, 0x01, 0x00, 0x05]);
        assert_eq!(requested.as_deref(), Ok(&[13, 2, 0x03, 0x00, 0x01, 0x00][..]));
        // The count limits the groups looked at.
        let limited = groups.handle_command(CMD_GET_GROUP_MEMBERSHIP, &[1, 0x09, 0x00, 0x01, 0x00]);
        assert_eq!(limited.as_deref(), Ok(&[13, 0][..]));
    }
}
