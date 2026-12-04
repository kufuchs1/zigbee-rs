//! Network management services (ZDP clusters 0x0031–0x0038).
//!
//! Includes neighbor-table (LQI), routing-table, binding-table queries,
//! leave, permit-joining, and NWK update requests/responses.

use crate::{
    ZdoError,
    ZdpStatus,
    binding_mgmt::{BindDstMode, BindTarget},
    codec::{Reader, Writer},
    discovery::read_status,
};
use heapless::Vec;
use zigbee_types::{IeeeAddress, ShortAddress};

/// Size of the `Status | TableEntries | StartIndex | ListCount` header of the
/// `Mgmt_Lqi_rsp`, `Mgmt_Rtg_rsp` and `Mgmt_Bind_rsp` lists.
const LIST_RSP_HEADER_LEN: usize = 4;

/// Size of a binding-table record with a group destination.
const GROUP_BINDING_RECORD_LEN: usize = 14;

/// Size of a binding-table record with an IEEE address and endpoint
/// destination.
const UNICAST_BINDING_RECORD_LEN: usize = 21;

/// Size of the fixed part of `Mgmt_NWK_Update_notify` (before the energy
/// values).
const NWK_UPDATE_NOTIFY_HEADER_LEN: usize = 10;

/// Most energy values a `Mgmt_NWK_Update_notify` keeps.
const MAX_ENERGY_VALUES: usize = 16;

/// `Mgmt_Leave_req` options bit: the device removes its children too.
const LEAVE_REMOVE_CHILDREN: u8 = 0x40;

/// `Mgmt_Leave_req` options bit: the device rejoins after leaving.
const LEAVE_REJOIN: u8 = 0x80;

/// `Mgmt_NWK_Update_req` `ScanDuration` of a channel change.
const NWK_UPDATE_CHANNEL_CHANGE: u8 = 0xFE;

/// `Mgmt_NWK_Update_req` `ScanDuration` of a network manager change.
const NWK_UPDATE_MANAGER_CHANGE: u8 = 0xFF;

/// Largest `Mgmt_NWK_Update_req` `ScanDuration` of an energy scan.
const NWK_UPDATE_MAX_SCAN_DURATION: u8 = 0x05;

/// `Mgmt_Rtg_req`: `start_index(1)`.
pub type MgmtRtgReq = MgmtLqiReq;

/// `Mgmt_Bind_req`: `start_index(1)`.
pub type MgmtBindReq = MgmtLqiReq;

/// `Mgmt_Permit_Joining_rsp`: `status(1)`.
pub type MgmtPermitJoiningRsp = MgmtLeaveRsp;

// ── Mgmt_Lqi (0x0031 / 0x8031) ─────────────────────────────────

/// `Mgmt_Lqi_req`: `start_index(1)`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct MgmtLqiReq {
    /// Index of the first requested table entry.
    pub start_index: u8,
}

impl MgmtLqiReq {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(start_index: u8) -> Self { Self { start_index } }

    /// Parse a `Mgmt_Lqi_req` / `Mgmt_Rtg_req` / `Mgmt_Bind_req` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] for an empty payload.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> { Ok(Self { start_index: Reader::new(data).byte()? }) }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is empty.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let mut writer = Writer::new(buf);
        writer.byte(self.start_index)?;
        Ok(writer.len())
    }
}

/// Single neighbor-table record inside [`MgmtLqiRsp`] (22 bytes).
///
/// ```text
/// ext_pan_id(8) | ext_addr(8) | nwk_addr(2) |
/// device_type(2b) | rx_on_idle(2b) | relationship(3b) | reserved(1b) |
/// permit_joining(2b) | reserved(6b) |
/// depth(1) | lqi(1)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NeighborTableRecord {
    /// Tree depth of the neighbor.
    pub depth:           u8,
    /// 2-bit device type (0=Coord, 1=Router, 2=EndDevice, 3=Unknown).
    pub device_type:     u8,
    /// IEEE address of the neighbor.
    pub extended_addr:   IeeeAddress,
    /// Extended PAN identifier of the neighbor's network.
    pub extended_pan_id: [u8; 8],
    /// Link quality of the neighbor's frames.
    pub lqi:             u8,
    /// Short address of the neighbor.
    pub network_addr:    ShortAddress,
    /// 2-bit permit-joining status (0=not accepting, 1=accepting, 2=unknown).
    pub permit_joining:  u8,
    /// 3-bit relationship (0=parent, 1=child, 2=sibling, 3=none,
    /// 4=`prev_child`).
    pub relationship:    u8,
    /// 2-bit rx-on-when-idle (0=off, 1=on, 2=unknown).
    pub rx_on_when_idle: u8,
}

impl NeighborTableRecord {
    /// On-the-wire size in bytes.
    pub const WIRE_SIZE: usize = 22;

    /// The record of the neighbor `extended_addr` (short address
    /// `network_addr`) on the network `extended_pan_id`; its type, relation,
    /// depth and link quality unknown or zero until set.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(extended_addr: IeeeAddress, extended_pan_id: [u8; 8], network_addr: ShortAddress) -> Self {
        Self {
            depth: 0,
            device_type: 3,
            extended_addr,
            extended_pan_id,
            lqi: 0,
            network_addr,
            permit_joining: 2,
            relationship: 3,
            rx_on_when_idle: 2,
        }
    }

    /// Parse one record from the front of `data`.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than
    /// [`Self::WIRE_SIZE`].
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let extended_pan_id = reader.array()?;
        let extended_addr = reader.array()?;
        let network_addr = reader.short_address()?;
        let flags = reader.byte()?;
        let permit_joining = reader.byte()? & 0x03;
        let depth = reader.byte()?;
        let lqi = reader.byte()?;
        Ok(Self {
            depth,
            device_type: flags & 0x03,
            extended_addr,
            extended_pan_id,
            lqi,
            network_addr,
            permit_joining,
            relationship: (flags >> 4_u32) & 0x07,
            rx_on_when_idle: (flags >> 2_u32) & 0x03,
        })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is shorter than
    /// [`Self::WIRE_SIZE`].
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() < Self::WIRE_SIZE {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.put(&self.extended_pan_id)?;
        writer.put(&self.extended_addr)?;
        writer.short_address(self.network_addr)?;
        writer.byte(
            (self.device_type & 0x03)
                | ((self.rx_on_when_idle & 0x03) << 2_u32)
                | ((self.relationship & 0x07) << 4_u32),
        )?;
        writer.byte(self.permit_joining & 0x03)?;
        writer.byte(self.depth)?;
        writer.byte(self.lqi)?;
        Ok(writer.len())
    }

    /// It with `depth` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_depth(mut self, value: u8) -> Self {
        self.depth = value;
        self
    }

    /// It with `device_type` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_device_type(mut self, value: u8) -> Self {
        self.device_type = value;
        self
    }

    /// It with `lqi` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_lqi(mut self, value: u8) -> Self {
        self.lqi = value;
        self
    }

    /// It with `permit_joining` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_permit_joining(mut self, value: u8) -> Self {
        self.permit_joining = value;
        self
    }

    /// It with `relationship` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_relationship(mut self, value: u8) -> Self {
        self.relationship = value;
        self
    }

    /// It with `rx_on_when_idle` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_rx_on_when_idle(mut self, value: u8) -> Self {
        self.rx_on_when_idle = value;
        self
    }
}

/// `Mgmt_Lqi_rsp`.
///
/// ```text
/// status(1) | neighbor_table_entries(1) | start_index(1) |
/// list_count(1) | neighbor_table_list(22·N)
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MgmtLqiRsp {
    /// Number of entries in the neighbor table.
    pub neighbor_table_entries: u8,
    /// The listed neighbor-table records.
    pub neighbor_table_list:    Vec<NeighborTableRecord, 16>,
    /// Index of the first listed record.
    pub start_index:            u8,
    /// Outcome of the request.
    pub status:                 ZdpStatus,
}

impl MgmtLqiRsp {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        neighbor_table_entries: u8,
        neighbor_table_list: Vec<NeighborTableRecord, 16>,
        start_index: u8,
        status: ZdpStatus,
    ) -> Self {
        Self { neighbor_table_entries, neighbor_table_list, start_index, status }
    }

    /// Parse a `Mgmt_Lqi_rsp` payload.
    ///
    /// A list cut short by the end of the frame ends at the last whole
    /// record; records beyond the sixteen the list holds are dropped.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the payload is shorter than its
    /// header, [`ZdoError::InvalidData`] for an unknown status.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let (reader, header) = list_rsp_header(data)?;
        let mut neighbor_table_list = Vec::new();
        for record in
            reader.rest().as_chunks::<{ NeighborTableRecord::WIRE_SIZE }>().0.iter().take(header.list_count.widen())
        {
            neighbor_table_list.push(NeighborTableRecord::parse(record)?).unwrap_or_else(drop);
        }
        Ok(Self {
            neighbor_table_entries: header.table_entries,
            neighbor_table_list,
            start_index: header.start_index,
            status: header.status,
        })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let records = &self.neighbor_table_list;
        let total = records.len().saturating_mul(NeighborTableRecord::WIRE_SIZE).saturating_add(LIST_RSP_HEADER_LEN);
        if buf.len() < total {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        // At most 16 records, so the count fits its byte.
        writer.put(&[self.status.into(), self.neighbor_table_entries, self.start_index, records.len().truncate()])?;
        for record in records {
            let len = record.serialize(writer.tail())?;
            writer.skip(len)?;
        }
        Ok(writer.len())
    }
}

// ── Mgmt_Rtg (0x0032 / 0x8032) ─────────────────────────────────

/// Single routing-table record (5 bytes).
///
/// ```text
/// dst_addr(2) | status(3b)|mem_constrained(1b)|many2one(1b)|rr_req(1b)|reserved(2b) |
/// next_hop(2)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RoutingTableRecord {
    /// Destination of the route.
    pub dst_addr:              ShortAddress,
    /// Whether the destination is a many-to-one concentrator.
    pub many_to_one:           bool,
    /// Whether the destination is memory constrained.
    pub memory_constrained:    bool,
    /// Next hop towards the destination.
    pub next_hop:              ShortAddress,
    /// Whether a route record is required before data is sent.
    pub route_record_required: bool,
    /// 3-bit route status.
    pub status:                u8,
}

impl RoutingTableRecord {
    /// On-the-wire size in bytes.
    pub const WIRE_SIZE: usize = 5;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        dst_addr: ShortAddress,
        many_to_one: bool,
        memory_constrained: bool,
        next_hop: ShortAddress,
        route_record_required: bool,
        status: u8,
    ) -> Self {
        Self { dst_addr, many_to_one, memory_constrained, next_hop, route_record_required, status }
    }

    /// Parse one record from the front of `data`.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than
    /// [`Self::WIRE_SIZE`].
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let dst_addr = reader.short_address()?;
        let flags = reader.byte()?;
        Ok(Self {
            dst_addr,
            many_to_one: flags & 0x10 != 0,
            memory_constrained: flags & 0x08 != 0,
            next_hop: reader.short_address()?,
            route_record_required: flags & 0x20 != 0,
            status: flags & 0x07,
        })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is shorter than
    /// [`Self::WIRE_SIZE`].
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() < Self::WIRE_SIZE {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.short_address(self.dst_addr)?;
        writer.byte(
            (self.status & 0x07)
                | (u8::from(self.memory_constrained) << 3_u32)
                | (u8::from(self.many_to_one) << 4_u32)
                | (u8::from(self.route_record_required) << 5_u32),
        )?;
        writer.short_address(self.next_hop)?;
        Ok(writer.len())
    }
}

/// `Mgmt_Rtg_rsp`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MgmtRtgRsp {
    /// Number of entries in the routing table.
    pub routing_table_entries: u8,
    /// The listed routing-table records.
    pub routing_table_list:    Vec<RoutingTableRecord, 16>,
    /// Index of the first listed record.
    pub start_index:           u8,
    /// Outcome of the request.
    pub status:                ZdpStatus,
}

impl MgmtRtgRsp {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        routing_table_entries: u8,
        routing_table_list: Vec<RoutingTableRecord, 16>,
        start_index: u8,
        status: ZdpStatus,
    ) -> Self {
        Self { routing_table_entries, routing_table_list, start_index, status }
    }

    /// Parse a `Mgmt_Rtg_rsp` payload.
    ///
    /// A list cut short by the end of the frame ends at the last whole
    /// record; records beyond the sixteen the list holds are dropped.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the payload is shorter than its
    /// header, [`ZdoError::InvalidData`] for an unknown status.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let (reader, header) = list_rsp_header(data)?;
        let mut routing_table_list = Vec::new();
        for record in
            reader.rest().as_chunks::<{ RoutingTableRecord::WIRE_SIZE }>().0.iter().take(header.list_count.widen())
        {
            routing_table_list.push(RoutingTableRecord::parse(record)?).unwrap_or_else(drop);
        }
        Ok(Self {
            routing_table_entries: header.table_entries,
            routing_table_list,
            start_index: header.start_index,
            status: header.status,
        })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let records = &self.routing_table_list;
        let total = records.len().saturating_mul(RoutingTableRecord::WIRE_SIZE).saturating_add(LIST_RSP_HEADER_LEN);
        if buf.len() < total {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        // At most 16 records, so the count fits its byte.
        writer.put(&[self.status.into(), self.routing_table_entries, self.start_index, records.len().truncate()])?;
        for record in records {
            let len = record.serialize(writer.tail())?;
            writer.skip(len)?;
        }
        Ok(writer.len())
    }
}

// ── Mgmt_Bind (0x0033 / 0x8033) ────────────────────────────────

/// Single binding-table record used in [`MgmtBindRsp`].
///
/// Same layout as a `Bind_req` payload (see
/// [`crate::binding_mgmt::BindReq`]).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BindingTableRecord {
    /// Cluster the binding is for.
    pub cluster_id:    u16,
    /// Destination of the binding.
    pub dst:           BindTarget,
    /// Destination address mode as received (0x01 group, 0x03 IEEE).
    pub dst_addr_mode: u8,
    /// IEEE address of the binding's source device.
    pub src_addr:      IeeeAddress,
    /// Source endpoint of the binding.
    pub src_endpoint:  u8,
}

impl BindingTableRecord {
    /// Parse one record from the front of `data`, returning it with the
    /// number of bytes it took.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than the record's
    /// destination mode needs, [`ZdoError::InvalidData`] for a reserved
    /// destination mode.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<(Self, usize), ZdoError> {
        let mut reader = Reader::new(data);
        let src_addr = reader.array()?;
        let src_endpoint = reader.byte()?;
        let cluster_id = reader.u16()?;
        let dst_addr_mode = reader.byte()?;
        let (dst, consumed) = match dst_addr_mode {
            0x01 => (BindTarget::Group(reader.u16()?), GROUP_BINDING_RECORD_LEN),
            0x03 => (
                BindTarget::Unicast { dst_addr: reader.array()?, dst_endpoint: reader.byte()? },
                UNICAST_BINDING_RECORD_LEN,
            ),
            _ => return Err(ZdoError::InvalidData),
        };
        Ok((Self { cluster_id, dst, dst_addr_mode, src_addr, src_endpoint }, consumed))
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// The destination address mode written is the one `dst` implies.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is shorter than
    /// [`Self::wire_size`].
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() < self.wire_size() {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.put(&self.src_addr)?;
        writer.byte(self.src_endpoint)?;
        writer.u16(self.cluster_id)?;
        match self.dst {
            BindTarget::Group(group) => {
                writer.byte(BindDstMode::Group.into())?;
                writer.u16(group)?;
            },
            BindTarget::Unicast { dst_addr, dst_endpoint } => {
                writer.byte(BindDstMode::Extended.into())?;
                writer.put(&dst_addr)?;
                writer.byte(dst_endpoint)?;
            },
        }
        Ok(writer.len())
    }

    /// On-the-wire size of the record: 14 bytes for a group destination, 21
    /// for an IEEE address and endpoint.
    #[must_use = "the size is only computed"]
    #[inline]
    pub const fn wire_size(&self) -> usize {
        match self.dst {
            BindTarget::Group(_) => GROUP_BINDING_RECORD_LEN,
            BindTarget::Unicast { dst_addr: _, dst_endpoint: _ } => UNICAST_BINDING_RECORD_LEN,
        }
    }
}

/// `Mgmt_Bind_rsp`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MgmtBindRsp {
    /// Number of entries in the binding table.
    pub binding_table_entries: u8,
    /// The listed binding-table records.
    pub binding_table_list:    Vec<BindingTableRecord, 16>,
    /// Index of the first listed record.
    pub start_index:           u8,
    /// Outcome of the request.
    pub status:                ZdpStatus,
}

impl MgmtBindRsp {
    /// Parse a `Mgmt_Bind_rsp` payload.
    ///
    /// The list ends at the end of the frame; records beyond the sixteen
    /// the list holds are checked but dropped.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the payload is shorter than its
    /// header or ends inside a record, [`ZdoError::InvalidData`] for an
    /// unknown status or a reserved destination mode.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let (mut reader, header) = list_rsp_header(data)?;
        let mut binding_table_list = Vec::new();
        for _ in 0..header.list_count {
            if reader.rest().is_empty() {
                break;
            }
            let (record, consumed) = BindingTableRecord::parse(reader.rest())?;
            reader.take(consumed)?;
            binding_table_list.push(record).unwrap_or_else(drop);
        }
        Ok(Self {
            binding_table_entries: header.table_entries,
            binding_table_list,
            start_index: header.start_index,
            status: header.status,
        })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let records = &self.binding_table_list;
        let mut writer = Writer::new(buf);
        // At most 16 records, so the count fits its byte.
        writer.put(&[self.status.into(), self.binding_table_entries, self.start_index, records.len().truncate()])?;
        for record in records {
            let len = record.serialize(writer.tail())?;
            writer.skip(len)?;
        }
        Ok(writer.len())
    }
}

// ── Mgmt_Leave (0x0034 / 0x8034) ───────────────────────────────

/// `Mgmt_Leave_req`: `device_address(8) | options(1)`.
///
/// Options byte: bit 6 = Remove Children, bit 7 = Rejoin.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct MgmtLeaveReq {
    /// IEEE address of the device asked to leave (all zero for the
    /// receiver).
    pub device_address:  IeeeAddress,
    /// Whether the device rejoins after leaving.
    pub rejoin:          bool,
    /// Whether the device removes its children too.
    pub remove_children: bool,
}

impl MgmtLeaveReq {
    /// On-the-wire size in bytes.
    pub const SIZE: usize = 9;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(device_address: IeeeAddress, rejoin: bool, remove_children: bool) -> Self {
        Self { device_address, rejoin, remove_children }
    }

    /// Parse a `Mgmt_Leave_req` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the payload is shorter than
    /// [`Self::SIZE`].
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let device_address = reader.array()?;
        let options = reader.byte()?;
        Ok(Self {
            device_address,
            rejoin: options & LEAVE_REJOIN != 0,
            remove_children: options & LEAVE_REMOVE_CHILDREN != 0,
        })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is shorter than
    /// [`Self::SIZE`].
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() < Self::SIZE {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.put(&self.device_address)?;
        let remove_children = if self.remove_children { LEAVE_REMOVE_CHILDREN } else { 0 };
        writer.byte(remove_children | if self.rejoin { LEAVE_REJOIN } else { 0 })?;
        Ok(writer.len())
    }
}

/// `Mgmt_Leave_rsp`: `status(1)`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct MgmtLeaveRsp {
    /// Outcome of the request.
    pub status: ZdpStatus,
}

impl MgmtLeaveRsp {
    /// Parse a `Mgmt_Leave_rsp` / `Mgmt_Permit_Joining_rsp` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] for an empty payload,
    /// [`ZdoError::InvalidData`] for an unknown status.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        Ok(Self { status: read_status(&mut Reader::new(data))? })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is empty.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let mut writer = Writer::new(buf);
        writer.byte(self.status.into())?;
        Ok(writer.len())
    }
}

// ── Mgmt_Permit_Joining (0x0036 / 0x8036) ──────────────────────

/// `Mgmt_Permit_Joining_req`: `permit_duration(1) | tc_significance(1)`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct MgmtPermitJoiningReq {
    /// Duration in seconds (0x00 = disable, 0xFF = indefinite).
    pub permit_duration: u8,
    /// 1 = also update Trust Center; 0 = local only.
    pub tc_significance: u8,
}

impl MgmtPermitJoiningReq {
    /// On-the-wire size in bytes.
    pub const SIZE: usize = 2;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(permit_duration: u8, tc_significance: u8) -> Self { Self { permit_duration, tc_significance } }

    /// Parse a `Mgmt_Permit_Joining_req` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the payload is shorter than
    /// [`Self::SIZE`].
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let [permit_duration, tc_significance] = Reader::new(data).array()?;
        Ok(Self { permit_duration, tc_significance })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is shorter than
    /// [`Self::SIZE`].
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let mut writer = Writer::new(buf);
        writer.put(&[self.permit_duration, self.tc_significance])?;
        Ok(writer.len())
    }
}

// ── Mgmt_NWK_Update (0x0038 / 0x8038) ──────────────────────────

/// Decoded `Mgmt_NWK_Update_req` payload.
///
/// The format depends on the `scan_duration` field:
/// * 0x00..=0x05 — energy detection scan, `scan_count` follows.
/// * 0xFE — channel change, `nwk_update_id` follows.
/// * 0xFF — NWK manager address change, `nwk_update_id` + `nwk_manager_addr`
///   follow.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MgmtNwkUpdateReq {
    /// Channel change request.
    ChannelChange {
        /// The network update identifier of the change.
        nwk_update_id: u8,
        /// The channel to change to (a single bit).
        scan_channels: u32,
    },
    /// Energy-detection scan request.
    EdScan {
        /// Channels to scan.
        scan_channels: u32,
        /// Number of scans.
        scan_count:    u8,
        /// Scan duration exponent (0..=5).
        scan_duration: u8,
    },
    /// NWK manager address change.
    ManagerChange {
        /// Short address of the new network manager.
        nwk_manager_addr: ShortAddress,
        /// The network update identifier of the change.
        nwk_update_id:    u8,
        /// The active channels.
        scan_channels:    u32,
    },
}

impl MgmtNwkUpdateReq {
    /// Parse a `Mgmt_NWK_Update_req` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the payload is shorter than its form
    /// needs, [`ZdoError::InvalidData`] for a reserved scan duration.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let scan_channels = u32::from_le_bytes(reader.array()?);
        match reader.byte()? {
            scan_duration @ 0x00..=NWK_UPDATE_MAX_SCAN_DURATION => {
                Ok(Self::EdScan { scan_channels, scan_duration, scan_count: reader.byte()? })
            },
            NWK_UPDATE_CHANNEL_CHANGE => Ok(Self::ChannelChange { scan_channels, nwk_update_id: reader.byte()? }),
            NWK_UPDATE_MANAGER_CHANGE => Ok(Self::ManagerChange {
                scan_channels,
                nwk_update_id: reader.byte()?,
                nwk_manager_addr: reader.short_address()?,
            }),
            _ => Err(ZdoError::InvalidData),
        }
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the request does not fit `buf`.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let (scan_channels, len) = match *self {
            Self::EdScan { scan_channels, scan_duration: _, scan_count: _ }
            | Self::ChannelChange { scan_channels, nwk_update_id: _ } => (scan_channels, 6),
            Self::ManagerChange { scan_channels, nwk_update_id: _, nwk_manager_addr: _ } => (scan_channels, 8),
        };
        if buf.len() < len {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.put(&scan_channels.to_le_bytes())?;
        match *self {
            Self::EdScan { scan_channels: _, scan_duration, scan_count } => writer.put(&[scan_duration, scan_count])?,
            Self::ChannelChange { scan_channels: _, nwk_update_id } => {
                writer.put(&[NWK_UPDATE_CHANNEL_CHANGE, nwk_update_id])?;
            },
            Self::ManagerChange { scan_channels: _, nwk_update_id, nwk_manager_addr } => {
                writer.put(&[NWK_UPDATE_MANAGER_CHANGE, nwk_update_id])?;
                writer.short_address(nwk_manager_addr)?;
            },
        }
        Ok(writer.len())
    }
}

/// `Mgmt_NWK_Update_notify` (response).
///
/// ```text
/// status(1) | scanned_channels(4) | total_tx(2) | tx_failures(2) |
/// list_count(1) | energy_values(N)
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MgmtNwkUpdateRsp {
    /// Energy measured on each scanned channel.
    pub energy_values:         Vec<u8, 16>,
    /// The channels scanned.
    pub scanned_channels:      u32,
    /// Outcome of the request.
    pub status:                ZdpStatus,
    /// Transmissions since the last reset.
    pub total_transmissions:   u16,
    /// Failed transmissions since the last reset.
    pub transmission_failures: u16,
}

impl MgmtNwkUpdateRsp {
    /// Parse a `Mgmt_NWK_Update_notify` payload.
    ///
    /// The energy list ends at the end of the frame; values beyond the
    /// sixteen the list holds are dropped.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the payload is shorter than its fixed
    /// part, [`ZdoError::InvalidData`] for an unknown status.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        if data.len() < NWK_UPDATE_NOTIFY_HEADER_LEN {
            return Err(ZdoError::InvalidLength);
        }
        let mut reader = Reader::new(data);
        let status = read_status(&mut reader)?;
        let scanned_channels = u32::from_le_bytes(reader.array()?);
        let total_transmissions = reader.u16()?;
        let transmission_failures = reader.u16()?;
        let count = reader.byte()?;
        let energy_values = reader.rest().iter().copied().take(count.widen()).take(MAX_ENERGY_VALUES).collect();
        Ok(Self { energy_values, scanned_channels, status, total_transmissions, transmission_failures })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() < NWK_UPDATE_NOTIFY_HEADER_LEN.saturating_add(self.energy_values.len()) {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.byte(self.status.into())?;
        writer.put(&self.scanned_channels.to_le_bytes())?;
        writer.u16(self.total_transmissions)?;
        writer.u16(self.transmission_failures)?;
        // At most 16 values, so the count fits its byte.
        writer.byte(self.energy_values.len().truncate())?;
        writer.put(&self.energy_values)?;
        Ok(writer.len())
    }
}

/// The `Status | TableEntries | StartIndex | ListCount` header of a
/// management list response.
struct ListRspHeader {
    /// Number of records listed.
    list_count:    u8,
    /// Index of the first listed record.
    start_index:   u8,
    /// Outcome of the request.
    status:        ZdpStatus,
    /// Number of entries in the table.
    table_entries: u8,
}

/// Read the header of a management list response, returning the reader at
/// the start of the list.
///
/// # Errors
///
/// [`ZdoError::InvalidLength`] when the payload is shorter than the header,
/// [`ZdoError::InvalidData`] for an unknown status.
const fn list_rsp_header(data: &[u8]) -> Result<(Reader<'_>, ListRspHeader), ZdoError> {
    if data.len() < LIST_RSP_HEADER_LEN {
        return Err(ZdoError::InvalidLength);
    }
    let mut reader = Reader::new(data);
    let status = read_status(&mut reader)?;
    let [table_entries, start_index, list_count] = reader.array()?;
    Ok((reader, ListRspHeader { list_count, start_index, status, table_entries }))
}
