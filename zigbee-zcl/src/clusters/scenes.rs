//! Scenes cluster (0x0005).
//!
//! Implements the ZCL Scenes cluster with a fixed-capacity scene table.
//! Supports Add Scene, View Scene, Remove Scene, Remove All Scenes,
//! Store Scene, Recall Scene, and Get Scene Membership commands.

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{
        AttributeStoreAccess,
        AttributeStoreMutAccess,
        Cluster,
        ClusterRole,
        append,
        color_control::{
            ATTR_COLOR_LOOP_ACTIVE,
            ATTR_COLOR_LOOP_DIRECTION,
            ATTR_COLOR_LOOP_TIME,
            ATTR_COLOR_TEMPERATURE_MIREDS,
            ATTR_CURRENT_SATURATION,
            ATTR_CURRENT_X,
            ATTR_CURRENT_Y,
            ATTR_ENHANCED_CURRENT_HUE,
            ColorControlCluster,
        },
        level_control::{ATTR_CURRENT_LEVEL, LevelControlCluster},
        on_off::{ATTR_ON_OFF, OnOffCluster},
        status_byte,
    },
    data_types::{ZclDataType, ZclValue},
};

pub const ATTR_SCENE_COUNT: AttributeId = AttributeId(0x0000);
pub const ATTR_CURRENT_SCENE: AttributeId = AttributeId(0x0001);
pub const ATTR_CURRENT_GROUP: AttributeId = AttributeId(0x0002);
pub const ATTR_SCENE_VALID: AttributeId = AttributeId(0x0003);
pub const ATTR_NAME_SUPPORT: AttributeId = AttributeId(0x0004);
pub const ATTR_LAST_CONFIGURED_BY: AttributeId = AttributeId(0x0005);

// Command IDs (client → server)
pub const CMD_ADD_SCENE: CommandId = CommandId(0x00);
pub const CMD_VIEW_SCENE: CommandId = CommandId(0x01);
pub const CMD_REMOVE_SCENE: CommandId = CommandId(0x02);
pub const CMD_REMOVE_ALL_SCENES: CommandId = CommandId(0x03);
pub const CMD_STORE_SCENE: CommandId = CommandId(0x04);
pub const CMD_RECALL_SCENE: CommandId = CommandId(0x05);
pub const CMD_GET_SCENE_MEMBERSHIP: CommandId = CommandId(0x06);

/// Maximum number of scenes the table can hold.
const MAX_SCENES: usize = 16;
/// Maximum extension data per scene (cluster attribute snapshots).
pub const MAX_EXTENSION_DATA: usize = 32;

/// The Recall Scene transition time that selects the scene's own one.
const USE_SCENE_TRANSITION: u16 = 0xFFFF;

/// Tenths of a second per second, for a scene's transition time.
const DECISECONDS_PER_SECOND: u16 = 10;

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 6] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_SCENE_COUNT,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "SceneCount",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_CURRENT_SCENE,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "CurrentScene",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_CURRENT_GROUP,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "CurrentGroup",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_SCENE_VALID,
            ZclDataType::Bool,
            AttributeAccess::ReadOnly,
            "SceneValid",
        ),
        value:      ZclValue::Bool(false),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_NAME_SUPPORT,
            ZclDataType::Bitmap8,
            AttributeAccess::ReadOnly,
            "NameSupport",
        ),
        value:      ZclValue::Bitmap8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LAST_CONFIGURED_BY,
            ZclDataType::IeeeAddr,
            AttributeAccess::ReadOnly,
            "LastConfiguredBy",
        ),
        value:      ZclValue::IeeeAddr(0),
    },
];

/// Extension field set storage for one scene.
pub type ExtensionData = heapless::Vec<u8, MAX_EXTENSION_DATA>;

/// Endpoint services the Scenes cluster needs but does not own (ZCL r8
/// §3.7.2.4): group membership and the scene extension field sets of the
/// other clusters on the same endpoint.
pub trait SceneContext {
    /// Append the current extension field sets (`cluster id`, `length`,
    /// attribute values) of every scene-capable cluster to `out`.
    ///
    /// # Errors
    ///
    /// `InsufficientSpace` when they do not fit; a context that cannot
    /// capture the endpoint's state fails with its own status.
    fn capture(&mut self, out: &mut ExtensionData) -> Result<(), ZclStatus>;
    /// Whether this endpoint is a member of `group_id` (never called for
    /// group 0x0000, which is always valid).
    fn is_group_member(&self, group_id: u16) -> bool;
    /// Apply stored extension field sets with a transition time in 1/10 s.
    ///
    /// # Errors
    ///
    /// `MalformedCommand` when a field set is truncated; a context that
    /// cannot restore the endpoint's state fails with its own status.
    fn recall(&mut self, ext: &[u8], transition_ds: u16) -> Result<(), ZclStatus>;
}

/// Context used by the plain [`Cluster::handle_command`] path, which has no
/// access to the rest of the endpoint: group membership is not checked and
/// Store/Recall of non-empty scenes fail instead of claiming success.
struct NoSceneContext;

impl SceneContext for NoSceneContext {
    #[inline]
    fn capture(&mut self, _out: &mut ExtensionData) -> Result<(), ZclStatus> { Err(ZclStatus::Failure) }

    #[inline]
    fn is_group_member(&self, _group_id: u16) -> bool { true }

    #[inline]
    fn recall(&mut self, ext: &[u8], _transition_ds: u16) -> Result<(), ZclStatus> {
        if ext.is_empty() { Ok(()) } else { Err(ZclStatus::Failure) }
    }
}

/// A cluster whose state is part of a scene (`OnOff`, Level Control, Color
/// Control, ...).
pub trait SceneCapable: Cluster {
    /// Apply recalled `(attribute, value)` pairs. The default writes the
    /// values directly (an immediate transition).
    #[inline]
    fn scene_apply(&mut self, id: AttributeId, value: ZclValue, _transition_ds: u16) {
        apply_directly(self.attributes_mut(), id, value);
    }

    /// Attributes of this cluster's extension field set, in wire order.
    fn scene_attributes(&self) -> &'static [AttributeId];
}

/// On/Off extension field set: `OnOff`.
impl SceneCapable for OnOffCluster {
    #[inline]
    fn scene_apply(&mut self, id: AttributeId, value: ZclValue, _transition_ds: u16) {
        apply_directly(self.attributes_mut(), id, value);
    }

    #[inline]
    fn scene_attributes(&self) -> &'static [AttributeId] { &[ATTR_ON_OFF] }
}

/// Level Control extension field set: `CurrentLevel`.
impl SceneCapable for LevelControlCluster {
    #[inline]
    fn scene_apply(&mut self, id: AttributeId, value: ZclValue, _transition_ds: u16) {
        apply_directly(self.attributes_mut(), id, value);
    }

    #[inline]
    fn scene_attributes(&self) -> &'static [AttributeId] { &[ATTR_CURRENT_LEVEL] }
}

/// Color Control extension field set (ZCL r8 §5.2.2.5): `CurrentX`,
/// `CurrentY`, `EnhancedCurrentHue`, `CurrentSaturation`, `ColorLoopActive`,
/// `ColorLoopDirection`, `ColorLoopTime`, `ColorTemperatureMireds`.
impl SceneCapable for ColorControlCluster {
    #[inline]
    fn scene_apply(&mut self, id: AttributeId, value: ZclValue, _transition_ds: u16) {
        apply_directly(self.attributes_mut(), id, value);
    }

    #[inline]
    fn scene_attributes(&self) -> &'static [AttributeId] {
        &[
            ATTR_CURRENT_X,
            ATTR_CURRENT_Y,
            ATTR_ENHANCED_CURRENT_HUE,
            ATTR_CURRENT_SATURATION,
            ATTR_COLOR_LOOP_ACTIVE,
            ATTR_COLOR_LOOP_DIRECTION,
            ATTR_COLOR_LOOP_TIME,
            ATTR_COLOR_TEMPERATURE_MIREDS,
        ]
    }
}

/// A scene table driven with endpoint context (implemented by
/// [`ScenesCluster`]), reachable through [`ClusterRole::SceneTable`].
pub trait SceneTable {
    /// Handle a Scenes command for an endpoint whose scene-capable clusters
    /// are `clusters` and whose group membership is `is_member`, so Store
    /// Scene captures and Recall Scene restores their state; see
    /// [`ScenesCluster::handle_command_with`].
    ///
    /// # Errors
    ///
    /// As [`ScenesCluster::handle_command_with`].
    fn handle_endpoint_command(
        &mut self,
        cmd_id: CommandId,
        payload: &[u8],
        clusters: &mut [&mut dyn SceneCapable],
        is_member: &dyn Fn(u16) -> bool,
    ) -> Result<heapless::Vec<u8, 64>, ZclStatus>;
}

impl SceneTable for ScenesCluster {
    #[inline]
    fn handle_endpoint_command(
        &mut self,
        cmd_id: CommandId,
        payload: &[u8],
        clusters: &mut [&mut dyn SceneCapable],
        is_member: &dyn Fn(u16) -> bool,
    ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        self.handle_command_with(cmd_id, payload, &mut SceneEndpoint::new(clusters, is_member))
    }
}

/// [`SceneContext`] over a set of scene-capable clusters on one endpoint.
#[non_exhaustive]
pub struct SceneEndpoint<'list, 'cluster> {
    /// The endpoint's scene-capable clusters.
    pub clusters:  &'list mut [&'cluster mut dyn SceneCapable],
    /// Group membership lookup for this endpoint.
    pub is_member: &'list dyn Fn(u16) -> bool,
}

impl<'list, 'cluster> SceneEndpoint<'list, 'cluster> {
    /// The context of an endpoint whose scene-capable clusters are
    /// `clusters` and whose group membership is `is_member`.
    #[inline]
    #[must_use = "the context is only built"]
    pub const fn new(
        clusters: &'list mut [&'cluster mut dyn SceneCapable],
        is_member: &'list dyn Fn(u16) -> bool,
    ) -> Self {
        Self { clusters, is_member }
    }
}

impl SceneContext for SceneEndpoint<'_, '_> {
    #[inline]
    fn capture(&mut self, out: &mut ExtensionData) -> Result<(), ZclStatus> {
        for cluster in self.clusters.iter() {
            let mut set = [0_u8; MAX_EXTENSION_DATA];
            let mut len = 0_usize;
            for &id in cluster.scene_attributes() {
                // The field set is a prefix: stop at the first attribute the
                // cluster does not implement.
                let Some(value) = cluster.attributes().get(id) else {
                    break;
                };
                let free = set.get_mut(len..).ok_or(ZclStatus::InsufficientSpace)?;
                let written = value.try_serialize(free).ok_or(ZclStatus::InsufficientSpace)?;
                len = len.checked_add(written).ok_or(ZclStatus::InsufficientSpace)?;
            }
            let field_set = set.get(..len).ok_or(ZclStatus::InsufficientSpace)?;
            let [id_low, id_high] = cluster.cluster_id().0.to_le_bytes();
            let length = u8::try_from(len).or(Err(ZclStatus::InsufficientSpace))?;
            out.extend_from_slice(&[id_low, id_high, length])
                .and_then(|()| out.extend_from_slice(field_set))
                .or(Err(ZclStatus::InsufficientSpace))?;
        }
        Ok(())
    }

    #[inline]
    fn is_group_member(&self, group_id: u16) -> bool { (self.is_member)(group_id) }

    #[inline]
    fn recall(&mut self, ext: &[u8], transition_ds: u16) -> Result<(), ZclStatus> {
        let mut rest = ext;
        while let Some((&[id_low, id_high, length], after_header)) = rest.split_first_chunk::<3>() {
            let cluster_id = u16::from_le_bytes([id_low, id_high]);
            let (mut data, after_set) =
                after_header.split_at_checked(usize::from(length)).ok_or(ZclStatus::MalformedCommand)?;
            rest = after_set;
            // Field sets for clusters not on this endpoint are ignored.
            let Some(cluster) = self.clusters.iter_mut().find(|cluster| cluster.cluster_id().0 == cluster_id) else {
                continue;
            };
            for &id in cluster.scene_attributes() {
                let Some(data_type) = cluster.attributes().find(id).map(|definition| definition.data_type) else {
                    break;
                };
                let Some((value, used)) = ZclValue::deserialize(data_type, data) else {
                    break;
                };
                data = data.get(used..).unwrap_or_default();
                cluster.scene_apply(id, value, transition_ds);
            }
        }
        Ok(())
    }
}

/// A single scene table entry.
#[derive(Debug, Clone)]
struct SceneEntry {
    /// Whether the entry holds a scene.
    active:          bool,
    /// The captured extension field sets.
    extension_data:  ExtensionData,
    /// The scene's group.
    group_id:        u16,
    /// The scene's identifier within its group.
    scene_id:        u8,
    /// The scene's transition time in seconds.
    transition_time: u16,
}

impl SceneEntry {
    /// An unused entry.
    const fn empty() -> Self {
        Self {
            active:          false,
            extension_data:  heapless::Vec::new(),
            group_id:        0,
            scene_id:        0,
            transition_time: 0,
        }
    }

    /// Whether the entry holds scene `scene_id` of group `group_id`.
    const fn is(&self, group_id: u16, scene_id: u8) -> bool {
        self.active && self.group_id == group_id && self.scene_id == scene_id
    }
}

/// Scenes cluster — full implementation with scene table.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::scenes::ScenesCluster`; the rename belongs to the integration step"
)]
pub struct ScenesCluster {
    /// The scene table.
    scenes: [SceneEntry; MAX_SCENES],
    /// The cluster's attributes.
    store:  AttributeStore<8>,
}

impl Default for ScenesCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl ScenesCluster {
    /// Add Scene body after group/scene id: `transition_time(2)` + name +
    /// extension field sets.
    fn add_scene(&mut self, group_id: u16, scene_id: u8, body: &[u8]) -> Result<ZclStatus, ZclStatus> {
        let malformed = ZclStatus::MalformedCommand;
        let (&transition_time, after_time) = body.split_first_chunk::<2>().ok_or(malformed)?;
        let (&name_len, after_name_len) = after_time.split_first().ok_or(malformed)?;
        // The name (not stored: NameSupport = 0) must be complete, or the
        // extension field sets would be misparsed.
        let ext = after_name_len.get(usize::from(name_len)..).ok_or(malformed)?;
        let Ok(extension_data) = ExtensionData::from_slice(ext) else {
            return Ok(ZclStatus::InsufficientSpace);
        };
        let Some(slot) = self.slot(group_id, scene_id).and_then(|idx| self.scenes.get_mut(idx)) else {
            return Ok(ZclStatus::InsufficientSpace);
        };
        *slot = SceneEntry {
            active: true,
            extension_data,
            group_id,
            scene_id,
            transition_time: u16::from_le_bytes(transition_time),
        };
        self.update_scene_count();
        Ok(ZclStatus::Success)
    }

    /// The scene `scene_id` of group `group_id`.
    fn find_scene(&self, group_id: u16, scene_id: u8) -> Option<&SceneEntry> {
        self.scenes.iter().find(|scene| scene.is(group_id, scene_id))
    }

    /// The Get Scene Membership response for group `group_id`.
    fn get_scene_membership(&self, group_id: u16, group_ok: bool) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        let capacity = u8::try_from(MAX_SCENES).unwrap_or(u8::MAX).saturating_sub(self.scene_count());
        let status = if group_ok { ZclStatus::Success } else { ZclStatus::InvalidField };
        let [group_low, group_high] = group_id.to_le_bytes();
        let mut resp = heapless::Vec::from_array([status_byte(status), capacity, group_low, group_high]);
        if group_ok {
            let scene_ids: heapless::Vec<u8, MAX_SCENES> = self
                .scenes
                .iter()
                .filter(|scene| scene.active && scene.group_id == group_id)
                .map(|scene| scene.scene_id)
                .collect();
            append(&mut resp, &[u8::try_from(scene_ids.len()).unwrap_or(u8::MAX)])?;
            append(&mut resp, &scene_ids)?;
        }
        Ok(resp)
    }

    /// Handle a Scenes command with access to the endpoint's groups and
    /// scene-capable clusters.
    ///
    /// # Errors
    ///
    /// `MalformedCommand` for a truncated payload, `UnsupClusterCommand` for
    /// a command this cluster does not receive, and the failure status of a
    /// Recall Scene (which has no response command).
    #[inline]
    pub fn handle_command_with(
        &mut self,
        cmd_id: CommandId,
        payload: &[u8],
        ctx: &mut dyn SceneContext,
    ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        let (&group, rest) = payload.split_first_chunk::<2>().ok_or(ZclStatus::MalformedCommand)?;
        let group_id = u16::from_le_bytes(group);
        // §3.7.2.4: every command naming a group the endpoint is not a
        // member of fails with INVALID_FIELD.
        let group_ok = group_id == 0 || ctx.is_group_member(group_id);
        match cmd_id {
            CMD_REMOVE_ALL_SCENES => {
                let status = if group_ok {
                    for scene in &mut self.scenes {
                        if scene.group_id == group_id {
                            scene.active = false;
                        }
                    }
                    self.update_scene_count();
                    ZclStatus::Success
                } else {
                    ZclStatus::InvalidField
                };
                Ok(Self::status_response(status, group_id, None))
            },
            CMD_GET_SCENE_MEMBERSHIP => self.get_scene_membership(group_id, group_ok),
            CMD_ADD_SCENE | CMD_VIEW_SCENE | CMD_REMOVE_SCENE | CMD_STORE_SCENE | CMD_RECALL_SCENE => {
                let (&scene_id, body) = rest.split_first().ok_or(ZclStatus::MalformedCommand)?;
                if !group_ok {
                    // Recall Scene has no response command: report errors
                    // through the Default Response.
                    return if cmd_id == CMD_RECALL_SCENE {
                        Err(ZclStatus::InvalidField)
                    } else {
                        Ok(Self::status_response(ZclStatus::InvalidField, group_id, Some(scene_id)))
                    };
                }
                let status = match cmd_id {
                    CMD_ADD_SCENE => self.add_scene(group_id, scene_id, body)?,
                    CMD_VIEW_SCENE => return self.view_scene(group_id, scene_id),
                    CMD_REMOVE_SCENE => self.remove_scene(group_id, scene_id),
                    CMD_STORE_SCENE => self.store_scene(group_id, scene_id, ctx),
                    CMD_RECALL_SCENE => {
                        // Recall Scene has no response command; errors go
                        // out as a Default Response.
                        let transition = body.first_chunk::<2>().map(|&bytes| u16::from_le_bytes(bytes));
                        return self.recall_scene(group_id, scene_id, transition, ctx).map(|()| heapless::Vec::new());
                    },
                    _ => return Err(ZclStatus::UnsupClusterCommand),
                };
                Ok(Self::status_response(status, group_id, Some(scene_id)))
            },
            _ => Err(ZclStatus::UnsupClusterCommand),
        }
    }

    /// A cluster with an empty scene table.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self {
        Self { scenes: [const { SceneEntry::empty() }; MAX_SCENES], store: AttributeStore::from_array(ATTRIBUTES) }
    }

    /// Recall Scene: apply the stored extension field sets. `transition`
    /// (1/10 s) overrides the scene's own transition time unless 0xFFFF.
    fn recall_scene(
        &mut self,
        group_id: u16,
        scene_id: u8,
        transition: Option<u16>,
        ctx: &mut dyn SceneContext,
    ) -> Result<(), ZclStatus> {
        let scene = self.find_scene(group_id, scene_id).ok_or(ZclStatus::NotFound)?;
        let transition_ds = transition
            .filter(|&deciseconds| deciseconds != USE_SCENE_TRANSITION)
            .unwrap_or_else(|| scene.transition_time.saturating_mul(DECISECONDS_PER_SECOND));
        ctx.recall(&scene.extension_data, transition_ds)?;
        self.set_current(group_id, scene_id);
        Ok(())
    }

    /// Remove Scene: drop scene `scene_id` of group `group_id`.
    fn remove_scene(&mut self, group_id: u16, scene_id: u8) -> ZclStatus {
        let Some(scene) = self.scenes.iter_mut().find(|scene| scene.is(group_id, scene_id)) else {
            return ZclStatus::NotFound;
        };
        scene.active = false;
        self.update_scene_count();
        ZclStatus::Success
    }

    /// Number of active scenes.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn scene_count(&self) -> u8 {
        u8::try_from(self.scenes.iter().filter(|scene| scene.active).count()).unwrap_or(u8::MAX)
    }

    /// Mark scene `scene_id` of group `group_id` as the current one.
    fn set_current(&mut self, group_id: u16, scene_id: u8) {
        self.store.update(ATTR_CURRENT_SCENE, ZclValue::U8(scene_id));
        self.store.update(ATTR_CURRENT_GROUP, ZclValue::U16(group_id));
        self.store.update(ATTR_SCENE_VALID, ZclValue::Bool(true));
    }

    /// The table index for scene `scene_id` of group `group_id`: its own
    /// entry, else the first unused one.
    fn slot(&self, group_id: u16, scene_id: u8) -> Option<usize> {
        self.scenes
            .iter()
            .position(|scene| scene.is(group_id, scene_id))
            .or_else(|| self.scenes.iter().position(|scene| !scene.active))
    }

    /// `status(1) + group_id(2) [+ scene_id(1)]` response.
    const fn status_response(status: ZclStatus, group_id: u16, scene_id: Option<u8>) -> heapless::Vec<u8, 64> {
        let [group_low, group_high] = group_id.to_le_bytes();
        match scene_id {
            Some(id) => heapless::Vec::from_array([status_byte(status), group_low, group_high, id]),
            None => heapless::Vec::from_array([status_byte(status), group_low, group_high]),
        }
    }

    /// Store Scene: snapshot the endpoint's scene-capable clusters.
    fn store_scene(&mut self, group_id: u16, scene_id: u8, ctx: &mut dyn SceneContext) -> ZclStatus {
        let transition_time = self.find_scene(group_id, scene_id).map_or(0, |scene| scene.transition_time);
        let Some(idx) = self.slot(group_id, scene_id) else {
            return ZclStatus::InsufficientSpace;
        };
        let mut extension_data = ExtensionData::new();
        if let Err(status) = ctx.capture(&mut extension_data) {
            return status;
        }
        if let Some(slot) = self.scenes.get_mut(idx) {
            *slot = SceneEntry { active: true, extension_data, group_id, scene_id, transition_time };
        }
        self.set_current(group_id, scene_id);
        self.update_scene_count();
        ZclStatus::Success
    }

    /// Publish the number of active scenes in `SceneCount`.
    fn update_scene_count(&mut self) {
        let count = self.scene_count();
        self.store.update(ATTR_SCENE_COUNT, ZclValue::U8(count));
    }

    /// The View Scene response for scene `scene_id` of group `group_id`.
    fn view_scene(&self, group_id: u16, scene_id: u8) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        let Some(scene) = self.find_scene(group_id, scene_id) else {
            return Ok(Self::status_response(ZclStatus::NotFound, group_id, Some(scene_id)));
        };
        let mut resp = Self::status_response(ZclStatus::Success, group_id, Some(scene_id));
        let [time_low, time_high] = scene.transition_time.to_le_bytes();
        // Name length 0: no name support.
        append(&mut resp, &[time_low, time_high, 0])?;
        append(&mut resp, &scene.extension_data)?;
        Ok(resp)
    }
}

impl Cluster for ScenesCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::SCENES }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::SceneTable(self) }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_array([
            CMD_ADD_SCENE.0,
            CMD_VIEW_SCENE.0,
            CMD_REMOVE_SCENE.0,
            CMD_REMOVE_ALL_SCENES.0,
            CMD_STORE_SCENE.0,
            CMD_GET_SCENE_MEMBERSHIP.0,
        ])
    }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        self.handle_command_with(cmd_id, payload, &mut NoSceneContext)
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
            CMD_ADD_SCENE.0,
            CMD_VIEW_SCENE.0,
            CMD_REMOVE_SCENE.0,
            CMD_REMOVE_ALL_SCENES.0,
            CMD_STORE_SCENE.0,
            CMD_RECALL_SCENE.0,
            CMD_GET_SCENE_MEMBERSHIP.0,
        ])
    }

    /// The scene table and its tracking attributes are owned entirely by
    /// this cluster (not an APS binding/group relationship), so a Basic
    /// cluster reset clears it back to the fresh-out-of-box state — the
    /// same effect as `RemoveAllScenes` for every group.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        for scene in &mut self.scenes {
            *scene = SceneEntry::empty();
        }
        self.store.update(ATTR_SCENE_COUNT, ZclValue::U8(0));
        self.store.update(ATTR_CURRENT_SCENE, ZclValue::U8(0));
        self.store.update(ATTR_CURRENT_GROUP, ZclValue::U16(0));
        self.store.update(ATTR_SCENE_VALID, ZclValue::Bool(false));
        self.store.update(ATTR_LAST_CONFIGURED_BY, ZclValue::IeeeAddr(0));
    }
}

/// Write a recalled `value` of attribute `id` directly (an immediate
/// transition), as recalled scenes bypass the attributes' access modes.
fn apply_directly(attributes: &mut dyn AttributeStoreMutAccess, id: AttributeId, value: ZclValue) {
    if let Err(status) = attributes.set_raw(id, value) {
        log::debug!("[Scenes] recalled attribute 0x{:04X} not applied: {status:?}", id.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clusters::on_off::{CMD_OFF, CMD_ON};

    /// An Add Scene payload for scene `scene` of `group` with a 5 s
    /// transition, an empty name and the extension field sets `ext`.
    fn add_payload(group: u16, scene: u8, ext: &[u8]) -> heapless::Vec<u8, 128> {
        let mut payload = heapless::Vec::new();
        assert_eq!(payload.extend_from_slice(&group.to_le_bytes()).ok(), Some(()));
        assert_eq!(payload.extend_from_slice(&[scene, 5, 0, 0]).ok(), Some(())); // tt = 5 s, empty name
        assert_eq!(payload.extend_from_slice(ext).ok(), Some(()));
        payload
    }

    /// The status byte that starts the response `rsp`.
    fn status_of(rsp: &Result<heapless::Vec<u8, 64>, ZclStatus>) -> Option<u8> {
        let bytes = rsp.as_ref().ok()?;
        bytes.first().copied()
    }

    #[test]
    fn capture_exceeding_capacity_is_insufficient_space() {
        let mut scenes = ScenesCluster::new();
        let mut first = ColorControlCluster::new();
        let mut second = ColorControlCluster::new();
        let mut third = ColorControlCluster::new();
        let member = |_group: u16| true;
        // 3 × (3 header + 13 value bytes) = 48 > MAX_EXTENSION_DATA.
        let mut clusters: [&mut dyn SceneCapable; 3] = [&mut first, &mut second, &mut third];
        let mut endpoint = SceneEndpoint::new(&mut clusters, &member);
        let rsp = scenes.handle_command_with(CMD_STORE_SCENE, &[0, 0, 1], &mut endpoint);
        assert_eq!(status_of(&rsp), Some(status_byte(ZclStatus::InsufficientSpace)));
        assert_eq!(scenes.scene_count(), 0);
    }

    #[test]
    fn oversized_extension_data_is_insufficient_space() {
        let mut scenes = ScenesCluster::new();
        let rsp = scenes.handle_command(CMD_ADD_SCENE, &add_payload(0, 1, &[0_u8; MAX_EXTENSION_DATA + 1]));
        assert_eq!(status_of(&rsp), Some(status_byte(ZclStatus::InsufficientSpace)));
        assert_eq!(scenes.scene_count(), 0);
        // Truncated name is malformed.
        assert_eq!(scenes.handle_command(CMD_ADD_SCENE, &[0, 0, 1, 0, 0, 4, b'a']), Err(ZclStatus::MalformedCommand));
    }

    #[test]
    fn plain_handle_command_never_claims_a_store_it_cannot_do() {
        let mut scenes = ScenesCluster::new();
        let stored = scenes.handle_command(CMD_STORE_SCENE, &[0, 0, 1]);
        assert_eq!(status_of(&stored), Some(status_byte(ZclStatus::Failure)));
        assert_eq!(scenes.scene_count(), 0);
        // A scene with extension data cannot be recalled without a context.
        let added = scenes.handle_command(CMD_ADD_SCENE, &add_payload(0, 2, &[6, 0, 1, 1]));
        assert_eq!(status_of(&added), Some(status_byte(ZclStatus::Success)));
        assert_eq!(scenes.handle_command(CMD_RECALL_SCENE, &[0, 0, 2]), Err(ZclStatus::Failure));
        assert_eq!(scenes.handle_command(CMD_RECALL_SCENE, &[0, 0, 9]), Err(ZclStatus::NotFound));
    }

    #[test]
    fn store_and_recall_round_trip_through_scene_capable_clusters() {
        let mut scenes = ScenesCluster::new();
        let mut on_off = OnOffCluster::new();
        let mut level = LevelControlCluster::new();
        let member = |group: u16| group == 0x0010;
        assert_eq!(on_off.handle_command(CMD_ON, &[]).err(), None);
        assert_eq!(level.handle_command(CommandId(0x00), &[0x80, 0, 0]).err(), None);
        let mut clusters: [&mut dyn SceneCapable; 2] = [&mut on_off, &mut level];
        let mut endpoint = SceneEndpoint::new(&mut clusters, &member);
        let stored = scenes.handle_command_with(CMD_STORE_SCENE, &[0x10, 0x00, 3], &mut endpoint);
        assert_eq!(status_of(&stored), Some(status_byte(ZclStatus::Success)));
        // Non-member group → INVALID_FIELD.
        let not_member = scenes.handle_command_with(CMD_STORE_SCENE, &[0x20, 0x00, 3], &mut endpoint);
        assert_eq!(status_of(&not_member), Some(status_byte(ZclStatus::InvalidField)));
        assert_eq!(
            scenes.handle_command_with(CMD_RECALL_SCENE, &[0x20, 0x00, 3], &mut endpoint),
            Err(ZclStatus::InvalidField)
        );
        let membership = scenes.handle_command_with(CMD_GET_SCENE_MEMBERSHIP, &[0x20, 0x00], &mut endpoint);
        assert_eq!(status_of(&membership), Some(status_byte(ZclStatus::InvalidField)));
        // View shows the captured field sets: OnOff=1, CurrentLevel=0x80.
        let view = scenes.handle_command(CMD_VIEW_SCENE, &[0x10, 0x00, 3]);
        assert_eq!(
            view.as_ref().ok().and_then(|bytes| bytes.get(7..)),
            Some(&[0x06, 0x00, 1, 1, 0x08, 0x00, 1, 0x80][..])
        );

        assert_eq!(on_off.handle_command(CMD_OFF, &[]).err(), None);
        assert_eq!(level.handle_command(CommandId(0x00), &[0x10, 0, 0]).err(), None);
        let mut recall_clusters: [&mut dyn SceneCapable; 2] = [&mut on_off, &mut level];
        let mut recall_endpoint = SceneEndpoint::new(&mut recall_clusters, &member);
        assert_eq!(scenes.handle_command_with(CMD_RECALL_SCENE, &[0x10, 0x00, 3], &mut recall_endpoint).err(), None);
        assert!(on_off.is_on());
        assert_eq!(level.attributes().get(ATTR_CURRENT_LEVEL), Some(&ZclValue::U8(0x80)));
        assert_eq!(scenes.attributes().get(ATTR_SCENE_VALID), Some(&ZclValue::Bool(true)));
    }
}
