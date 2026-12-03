//! Discover Attributes (0x0C/0x0D) and Discover Commands Received/Generated
//! (0x11/0x12/0x13/0x14).

use crate::{
    AttributeId,
    attribute::AttributeAccess,
    clusters::AttributeStoreAccess,
    data_types::ZclDataType,
    foundation::PayloadWriter,
};

/// Maximum attributes returned in a single discover response.
pub const MAX_DISCOVER: usize = 16;

/// Maximum command IDs returned in a single discover-commands response.
pub const MAX_DISCOVER_COMMANDS: usize = 32;

/// Discover Attributes request.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime and zigbee-tests build requests with struct literals; the switch to a constructor \
              belongs to the integration step"
)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `discover::DiscoverAttributesRequest`; the rename belongs to the \
              integration step"
)]
pub struct DiscoverAttributesRequest {
    /// Maximum number of attribute IDs to return.
    pub max_results: u8,
    /// Start attribute identifier.
    pub start_id:    AttributeId,
}

/// A single entry in the Discover Attributes Response.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`DiscoverAttributesResponse::attributes` holds it); the rename belongs to \
              the integration step"
)]
pub struct DiscoverAttributeInfo {
    /// The attribute's data type.
    pub data_type: ZclDataType,
    /// The attribute identifier.
    pub id:        AttributeId,
}

/// Discover Attributes Response.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`process_discover_dyn` returns it); the rename belongs to the integration \
              step"
)]
pub struct DiscoverAttributesResponse {
    /// The discovered attributes, in ascending ID order.
    pub attributes: heapless::Vec<DiscoverAttributeInfo, MAX_DISCOVER>,
    /// `true` when the entire attribute list has been returned.
    pub complete:   bool,
}

/// Discover Commands Received/Generated request (0x11 / 0x13) — same wire
/// format.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `discover::DiscoverCommandsRequest`; the rename belongs to the integration step"
)]
pub struct DiscoverCommandsRequest {
    /// Maximum number of command IDs to return.
    pub max_results:      u8,
    /// First command identifier to return.
    pub start_command_id: u8,
}

/// Discover Commands Received/Generated response (0x12 / 0x14) — same wire
/// format.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`process_discover_commands` returns it); the rename belongs to the \
              integration step"
)]
pub struct DiscoverCommandsResponse {
    /// The matching command identifiers.
    pub command_ids: heapless::Vec<u8, MAX_DISCOVER_COMMANDS>,
    /// `true` when the entire command list has been returned.
    pub complete:    bool,
}

/// A single entry in the Discover Attributes Extended Response.
/// Includes access control flags per ZCL spec §2.5.14.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`DiscoverAttributesExtendedResponse::attributes` holds it); the rename \
              belongs to the integration step"
)]
pub struct DiscoverAttributeExtendedInfo {
    /// Bit 0: readable, Bit 1: writable, Bit 2: reportable.
    pub access_control: u8,
    /// The attribute's data type.
    pub data_type:      ZclDataType,
    /// The attribute identifier.
    pub id:             AttributeId,
}

/// Discover Attributes Extended Response.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`process_discover_extended_dyn` returns it); the rename belongs to the \
              integration step"
)]
pub struct DiscoverAttributesExtendedResponse {
    /// The discovered attributes, in ascending ID order.
    pub attributes: heapless::Vec<DiscoverAttributeExtendedInfo, MAX_DISCOVER>,
    /// `true` when the entire attribute list has been returned.
    pub complete:   bool,
}

impl DiscoverAttributesRequest {
    /// Parse from ZCL payload (2 bytes `start_id` + 1 byte max).
    #[inline]
    #[must_use = "the request is only parsed"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let [low, high, max_results, ..] = *data else { return None };
        Some(Self { max_results, start_id: AttributeId(u16::from_le_bytes([low, high])) })
    }

    /// Serialize to ZCL payload bytes. Returns bytes written (3, or 0 when
    /// `buf` is shorter).
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> usize {
        let Some(out) = buf.first_chunk_mut::<3>() else { return 0 };
        let [low, high] = self.start_id.0.to_le_bytes();
        *out = [low, high, self.max_results];
        3
    }
}

impl DiscoverAttributesResponse {
    /// Serialize the response to ZCL payload bytes.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let Some((flag, records)) = buf.split_first_mut() else { return 0 };
        let mut out = PayloadWriter::new(records);
        let mut complete = self.complete;
        for info in &self.attributes {
            let [low, high] = info.id.0.to_le_bytes();
            if out.put(&[low, high, u8::from(info.data_type)]).is_none() {
                // Truncated: the requester must continue discovery.
                complete = false;
                break;
            }
        }
        *flag = u8::from(complete);
        out.len().saturating_add(1)
    }
}

impl DiscoverCommandsRequest {
    /// Parse from ZCL payload (1 byte `start_id` + 1 byte max).
    #[inline]
    #[must_use = "the request is only parsed"]
    pub const fn parse(data: &[u8]) -> Option<Self> {
        let [start_command_id, max_results, ..] = *data else { return None };
        Some(Self { max_results, start_command_id })
    }

    /// Serialize to ZCL payload bytes. Returns bytes written (2, or 0 when
    /// `buf` is shorter).
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> usize {
        let Some(out) = buf.first_chunk_mut::<2>() else { return 0 };
        *out = [self.start_command_id, self.max_results];
        2
    }
}

impl DiscoverCommandsResponse {
    /// Serialize the response: 1 byte complete flag + N command-ID bytes.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let Some((flag, rest)) = buf.split_first_mut() else { return 0 };
        let ids = self.command_ids.get(..rest.len()).unwrap_or(&self.command_ids);
        if let Some(out) = rest.get_mut(..ids.len()) {
            out.copy_from_slice(ids);
        }
        *flag = u8::from(self.complete && ids.len() == self.command_ids.len());
        ids.len().saturating_add(1)
    }
}

impl DiscoverAttributesExtendedResponse {
    /// Serialize: 1 byte complete + N*(2 id + 1 type + 1 access) = 4 bytes per
    /// entry.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let Some((flag, records)) = buf.split_first_mut() else { return 0 };
        let mut out = PayloadWriter::new(records);
        let mut complete = self.complete;
        for info in &self.attributes {
            let [low, high] = info.id.0.to_le_bytes();
            if out.put(&[low, high, u8::from(info.data_type), info.access_control]).is_none() {
                complete = false;
                break;
            }
        }
        *flag = u8::from(complete);
        out.len().saturating_add(1)
    }
}

/// The access control field of an attribute with access mode `access`
/// (ZCL r8 §2.5.24): bit 0 readable, bit 1 writable, bit 2 reportable.
const fn access_control(access: AttributeAccess) -> u8 {
    match access {
        AttributeAccess::ReadOnly | AttributeAccess::Reportable => 0b101,
        AttributeAccess::WriteOnly => 0b010,
        AttributeAccess::ReadWrite => 0b111,
    }
}

/// Process a discover request using a type-erased attribute store.
#[inline]
pub fn process_discover_dyn(
    store: &dyn AttributeStoreAccess,
    request: &DiscoverAttributesRequest,
) -> DiscoverAttributesResponse {
    // Same selection as the extended variant, without the access flags; both
    // responses hold `MAX_DISCOVER` entries.
    let extended = process_discover_extended_dyn(store, request);
    DiscoverAttributesResponse {
        attributes: extended
            .attributes
            .iter()
            .map(|info| DiscoverAttributeInfo { data_type: info.data_type, id: info.id })
            .collect(),
        complete:   extended.complete,
    }
}

/// Return the command IDs of `all_commands` that are `>= start_id`, in
/// ascending order, up to `max_results` (ZCL r8 §2.5.19/§2.5.21).
#[inline]
#[must_use = "the commands are only listed"]
pub fn process_discover_commands(all_commands: &[u8], start_id: u8, max_results: u8) -> DiscoverCommandsResponse {
    let mut command_ids: heapless::Vec<u8, MAX_DISCOVER_COMMANDS> = heapless::Vec::new();
    // The smallest command ID still to list; 0x100 once 0xFF is listed.
    let mut floor = start_id.widen::<u16>();
    let complete = loop {
        let Some(id) = all_commands.iter().copied().filter(|&command| command.widen::<u16>() >= floor).min() else {
            break true;
        };
        if command_ids.len() >= max_results.widen::<usize>() || command_ids.push(id).is_err() {
            break false;
        }
        floor = id.widen::<u16>().saturating_add(1);
    };

    DiscoverCommandsResponse { command_ids, complete }
}

/// Process a Discover Attributes Extended request.
/// Returns attribute info with access control flags.
#[inline]
pub fn process_discover_extended_dyn(
    store: &dyn AttributeStoreAccess,
    request: &DiscoverAttributesRequest,
) -> DiscoverAttributesExtendedResponse {
    // Attributes are reported in ascending ID order starting at the start
    // ID (ZCL r8 §2.5.13/§2.5.23); a selection pass per entry keeps this
    // allocation-free. `complete` is false whenever any attribute remains.
    let all = store.all_ids();
    let mut attributes = heapless::Vec::new();
    // The smallest attribute ID still to list; 0x1_0000 once 0xFFFF is listed.
    let mut floor = request.start_id.0.widen::<u32>();
    let complete = loop {
        let Some(id) = all.iter().map(|attribute| attribute.0).filter(|&id| id.widen::<u32>() >= floor).min() else {
            break true;
        };
        if attributes.len() >= request.max_results.widen::<usize>() {
            break false;
        }
        if let Some(definition) = store.find(AttributeId(id)) {
            let info = DiscoverAttributeExtendedInfo {
                access_control: access_control(definition.access),
                data_type:      definition.data_type,
                id:             definition.id,
            };
            if attributes.push(info).is_err() {
                break false;
            }
        }
        floor = id.widen::<u32>().saturating_add(1);
    };

    DiscoverAttributesExtendedResponse { attributes, complete }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
        data_types::ZclValue,
    };

    /// A store of read-only U8 attributes with the IDs `ids`.
    fn store(ids: &[u16]) -> AttributeStore<24> {
        let mut store = AttributeStore::new();
        for &id in ids {
            let definition = AttributeDefinition::new(AttributeId(id), ZclDataType::U8, AttributeAccess::ReadOnly, "a");
            assert_eq!(store.register(definition, ZclValue::U8(0)), Ok(()));
        }
        store
    }

    /// The attribute IDs of `response`, in order.
    fn ids(response: &DiscoverAttributesResponse) -> heapless::Vec<u16, MAX_DISCOVER> {
        response.attributes.iter().map(|info| info.id.0).collect()
    }

    /// A request for up to `max_results` attributes from `start`.
    const fn request(start: u16, max_results: u8) -> DiscoverAttributesRequest {
        DiscoverAttributesRequest { max_results, start_id: AttributeId(start) }
    }

    #[test]
    fn attributes_are_returned_ascending_from_start_id() {
        let store = store(&[0x0010, 0x0002, 0xFFFD, 0x0000, 0x0005]);
        let response = process_discover_dyn(&store, &request(1, 10));
        assert_eq!(ids(&response).as_slice(), &[0x0002, 0x0005, 0x0010, 0xFFFD]);
        assert!(response.complete);
    }

    #[test]
    fn truncation_clears_the_complete_flag() {
        let three = store(&[3, 1, 2]);
        let first_two = process_discover_dyn(&three, &request(0, 2));
        assert_eq!(ids(&first_two).as_slice(), &[1, 2]);
        assert!(!first_two.complete);
        // Exactly the remaining attributes: complete.
        let last = process_discover_dyn(&three, &request(3, 1));
        assert_eq!(ids(&last).as_slice(), &[3]);
        assert!(last.complete);
        // More attributes than MAX_DISCOVER.
        let many: heapless::Vec<u16, 24> = (0..20_u16).rev().collect();
        let twenty = store(&many);
        let capped = process_discover_dyn(&twenty, &request(0, 0xFF));
        assert_eq!(capped.attributes.len(), MAX_DISCOVER);
        assert_eq!(capped.attributes.get(15).map(|info| info.id), Some(AttributeId(15)));
        assert!(!capped.complete);
        let extended = process_discover_extended_dyn(&twenty, &request(0, 0xFF));
        assert_eq!(extended.attributes.len(), MAX_DISCOVER);
        assert!(!extended.complete);
        // Buffer truncation also clears the flag in the serialized frame.
        let both = process_discover_dyn(&store(&[1, 2]), &request(0, 10));
        assert!(both.complete);
        let mut buf = [0_u8; 5];
        assert_eq!(both.serialize(&mut buf), 4);
        assert_eq!(buf.first(), Some(&0));
    }

    #[test]
    fn commands_are_sorted_and_flag_reflects_truncation() {
        let from_one = process_discover_commands(&[5, 0, 3, 1], 1, 10);
        assert_eq!(from_one.command_ids.as_slice(), &[1, 3, 5]);
        assert!(from_one.complete);
        let first_two = process_discover_commands(&[5, 0, 3, 1], 0, 2);
        assert_eq!(first_two.command_ids.as_slice(), &[0, 1]);
        assert!(!first_two.complete);
        let mut buf = [0_u8; 2];
        let truncated = process_discover_commands(&[1, 2], 0, 10);
        assert_eq!(truncated.serialize(&mut buf), 2);
        assert_eq!(buf, [0, 1]);
    }

    #[test]
    fn access_control_bits_match_access_predicates_and_edge_ids() {
        for access in [
            AttributeAccess::ReadOnly,
            AttributeAccess::WriteOnly,
            AttributeAccess::ReadWrite,
            AttributeAccess::Reportable,
        ] {
            let mut store: AttributeStore<2> = AttributeStore::new();
            for id in [0xFFFF, 0] {
                let definition = AttributeDefinition::new(AttributeId(id), ZclDataType::U8, access, "a");
                assert_eq!(store.register(definition, ZclValue::U8(0)), Ok(()));
            }
            let response = process_discover_extended_dyn(&store, &request(0, 10));
            assert!(response.complete);
            let [first, second] = assert_some!(response.attributes.as_array::<2>()).each_ref();
            assert_eq!((first.id, second.id), (AttributeId(0), AttributeId(0xFFFF)));
            let want = u8::from(access.is_readable())
                | (u8::from(access.is_writable()) << 1_u8)
                | (u8::from(access.is_reportable()) << 2_u8);
            assert_eq!(first.access_control, want);
        }
        let last = process_discover_commands(&[0xFF, 0], 0xFF, 10);
        assert_eq!(last.command_ids.as_slice(), &[0xFF]);
        assert!(last.complete);
    }
}
