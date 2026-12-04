//! Device and service discovery (ZDP clusters 0x0000 – 0x0099).
//!
//! Each ZDP command has a request struct and a response struct with
//! `serialize` / `parse` methods.  The transaction-sequence number (TSN)
//! is **not** included in these structs — it is prepended/stripped by the
//! ZDP dispatcher in [`crate::handler`].

use crate::{
    ZDP_MAX_RX_PAYLOAD,
    ZdoError,
    ZdpStatus,
    codec::{Reader, Writer},
    descriptors::{MAX_CLUSTERS, NodeDescriptor, PowerDescriptor, SimpleDescriptor, write_clusters},
};
use heapless::Vec;
use zigbee_types::{IeeeAddress, ShortAddress};

/// Largest `NumAssocDev` one unfragmented address response can carry.
///
/// `(ZDP_MAX_RX_PAYLOAD - TSN(1) - 13) / 2 = 43`, reached by an unsecured
/// frame. A NWK-secured response holds at most 34 and a concentrator's own
/// response 25, so every frame this stack can receive or send fits.
pub const NWK_ADDR_RSP_MAX_ASSOC_DEV: usize = (ZDP_MAX_RX_PAYLOAD - 1 - NwkAddrRsp::MIN_SIZE - 2).div_euclid(2);

const _: () = assert!(NWK_ADDR_RSP_MAX_ASSOC_DEV == 43, "43 addresses fill an unsecured frame");

/// Capacity of the endpoint lists of [`ActiveEpRsp`] and [`MatchDescRsp`].
const MAX_ENDPOINT_LIST: usize = 32;

// An endpoint count goes on the wire as one byte.
const _: () = assert!(MAX_ENDPOINT_LIST <= 0xFF, "an endpoint count is one byte");

/// Size of the `Status | NWKAddrOfInterest` prefix of a descriptor response.
const RSP_HEADER_LEN: usize = 3;

// ── NWK_addr (0x0000 / 0x8000) ─────────────────────────────────

/// Request type field for address discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum RequestType {
    /// Single device response.
    Single   = 0x00,
    /// Extended response (include associated device list).
    Extended = 0x01,
}

impl RequestType {
    /// The request type with the code `code`.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidData`] for a reserved code.
    const fn parse(code: u8) -> Result<Self, ZdoError> {
        match code {
            0 => Ok(Self::Single),
            1 => Ok(Self::Extended),
            _ => Err(ZdoError::InvalidData),
        }
    }
}

const impl From<RequestType> for u8 {
    /// The request type field on the wire.
    #[inline]
    fn from(request_type: RequestType) -> Self {
        match request_type {
            RequestType::Single => 0x00,
            RequestType::Extended => 0x01,
        }
    }
}

/// `NWK_addr_req` — resolve an IEEE address to a NWK address.
///
/// ```text
/// IEEE_addr(8) | request_type(1) | start_index(1)
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NwkAddrReq {
    /// IEEE address to resolve.
    pub ieee_addr:    IeeeAddress,
    /// Single or extended response.
    pub request_type: RequestType,
    /// First associated device to list in an extended response.
    pub start_index:  u8,
}

impl NwkAddrReq {
    /// On-the-wire size in bytes.
    pub const MIN_SIZE: usize = 10;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(ieee_addr: IeeeAddress, request_type: RequestType, start_index: u8) -> Self {
        Self { ieee_addr, request_type, start_index }
    }

    /// Parse a `NWK_addr_req` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than
    /// [`Self::MIN_SIZE`], [`ZdoError::InvalidData`] for a reserved request
    /// type.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let ieee_addr = reader.array()?;
        let [request_type, start_index] = reader.array()?;
        Ok(Self { ieee_addr, request_type: RequestType::parse(request_type)?, start_index })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is shorter than
    /// [`Self::MIN_SIZE`].
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() < Self::MIN_SIZE {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.put(&self.ieee_addr)?;
        writer.put(&[self.request_type.into(), self.start_index])?;
        Ok(writer.len())
    }
}

/// `NWK_addr_rsp` — response to [`NwkAddrReq`] (R22 Table 2-92).
///
/// ```text
/// status(1) | IEEE_addr(8) | NWK_addr(2) | [num_assoc(1) | [start_idx(1) | assoc_list(2·N)]]
/// ```
///
/// Accepted structural forms (checked identically for every status):
/// * 11 octets — no association extension;
/// * 12 octets — `NumAssocDev = 0`, no `StartIndex`;
/// * ≥ 13 octets — `NumAssocDev = N`, `StartIndex` and at least `2·N` list
///   octets; trailing octets after the declared list are ignored.
///
/// A successful parse always holds exactly `NumAssocDev` addresses. This is a
/// structural check only: R22 §2.4.3.1.1 omits the association extension from
/// Single and non-SUCCESS responses, and matching the form to the request type
/// and status is left to the caller.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NwkAddrRsp {
    /// Short addresses of the listed associated devices.
    pub assoc_dev_list: Vec<ShortAddress, NWK_ADDR_RSP_MAX_ASSOC_DEV>,
    /// IEEE address of the device.
    pub ieee_addr:      IeeeAddress,
    /// Number of associated devices listed (0 omits the list).
    pub num_assoc_dev:  u8,
    /// Short address of the device.
    pub nwk_addr:       ShortAddress,
    /// Index of the first listed associated device.
    pub start_index:    u8,
    /// Outcome of the request.
    pub status:         ZdpStatus,
}

impl NwkAddrRsp {
    /// Size without the association extension.
    pub const MIN_SIZE: usize = 11;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        assoc_dev_list: Vec<ShortAddress, NWK_ADDR_RSP_MAX_ASSOC_DEV>,
        ieee_addr: IeeeAddress,
        num_assoc_dev: u8,
        nwk_addr: ShortAddress,
        start_index: u8,
        status: ZdpStatus,
    ) -> Self {
        Self { assoc_dev_list, ieee_addr, num_assoc_dev, nwk_addr, start_index, status }
    }

    /// Parse a `NWK_addr_rsp` / `IEEE_addr_rsp` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] for a truncated frame,
    /// [`ZdoError::InvalidData`] for an unknown status or a list longer than
    /// [`NWK_ADDR_RSP_MAX_ASSOC_DEV`].
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        if data.len() < Self::MIN_SIZE {
            return Err(ZdoError::InvalidLength);
        }
        let mut reader = Reader::new(data);
        let status = read_status(&mut reader)?;
        let ieee_addr = reader.array()?;
        let nwk_addr = reader.short_address()?;
        let (num_assoc_dev, start_index) = match *reader.rest() {
            [] | [0] => (0, 0),
            [_] => return Err(ZdoError::InvalidLength),
            [..] => (reader.byte()?, reader.byte()?),
        };
        let count = num_assoc_dev.widen::<usize>();
        let list = reader.take(count.saturating_mul(2))?;
        if count > NWK_ADDR_RSP_MAX_ASSOC_DEV {
            return Err(ZdoError::InvalidData);
        }
        let assoc_dev_list = list
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(|address| ShortAddress::new(u16::from_le_bytes(address)))
            .collect();
        Ok(Self { assoc_dev_list, ieee_addr, num_assoc_dev, nwk_addr, start_index, status })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// The association extension is written when `num_assoc_dev` is not 0.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let extension =
            if self.num_assoc_dev > 0 { self.assoc_dev_list.len().saturating_mul(2).saturating_add(2) } else { 0 };
        if buf.len() < Self::MIN_SIZE.saturating_add(extension) {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.byte(self.status.into())?;
        writer.put(&self.ieee_addr)?;
        writer.short_address(self.nwk_addr)?;
        if self.num_assoc_dev > 0 {
            writer.put(&[self.num_assoc_dev, self.start_index])?;
            for address in &self.assoc_dev_list {
                writer.short_address(*address)?;
            }
        }
        Ok(writer.len())
    }
}

// ── IEEE_addr (0x0001 / 0x8001) ─────────────────────────────────

/// `IEEE_addr_req` — resolve a NWK address to an IEEE address.
///
/// ```text
/// NWK_addr_of_interest(2) | request_type(1) | start_index(1)
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IeeeAddrReq {
    /// Short address to resolve.
    pub nwk_addr_of_interest: ShortAddress,
    /// Single or extended response.
    pub request_type:         RequestType,
    /// First associated device to list in an extended response.
    pub start_index:          u8,
}

impl IeeeAddrReq {
    /// On-the-wire size in bytes.
    pub const MIN_SIZE: usize = 4;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(nwk_addr_of_interest: ShortAddress, request_type: RequestType, start_index: u8) -> Self {
        Self { nwk_addr_of_interest, request_type, start_index }
    }

    /// Parse an `IEEE_addr_req` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than
    /// [`Self::MIN_SIZE`], [`ZdoError::InvalidData`] for a reserved request
    /// type.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let nwk_addr_of_interest = reader.short_address()?;
        let [request_type, start_index] = reader.array()?;
        Ok(Self { nwk_addr_of_interest, request_type: RequestType::parse(request_type)?, start_index })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is shorter than
    /// [`Self::MIN_SIZE`].
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() < Self::MIN_SIZE {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.short_address(self.nwk_addr_of_interest)?;
        writer.put(&[self.request_type.into(), self.start_index])?;
        Ok(writer.len())
    }
}

/// `IEEE_addr_rsp` — same structure as [`NwkAddrRsp`].
pub type IeeeAddrRsp = NwkAddrRsp;

// ── Node_Desc (0x0002 / 0x8002) ────────────────────────────────

/// `Node_Desc_req`: `NWK_addr_of_interest(2)`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NodeDescReq {
    /// Short address of the device whose descriptor is requested.
    pub nwk_addr_of_interest: ShortAddress,
}

impl NodeDescReq {
    /// On-the-wire size in bytes.
    pub const SIZE: usize = 2;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(nwk_addr_of_interest: ShortAddress) -> Self { Self { nwk_addr_of_interest } }

    /// Parse a `Node_Desc_req` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than
    /// [`Self::SIZE`].
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        Ok(Self { nwk_addr_of_interest: Reader::new(data).short_address()? })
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
        writer.short_address(self.nwk_addr_of_interest)?;
        Ok(writer.len())
    }
}

/// `Node_Desc_rsp`: `status(1) | NWK_addr(2) | node_descriptor(13)`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NodeDescRsp {
    /// The node descriptor, present on success.
    pub node_descriptor:      Option<NodeDescriptor>,
    /// Short address of the device the descriptor describes.
    pub nwk_addr_of_interest: ShortAddress,
    /// Outcome of the request.
    pub status:               ZdpStatus,
}

impl NodeDescRsp {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        node_descriptor: Option<NodeDescriptor>,
        nwk_addr_of_interest: ShortAddress,
        status: ZdpStatus,
    ) -> Self {
        Self { node_descriptor, nwk_addr_of_interest, status }
    }

    /// Parse a `Node_Desc_rsp` payload.
    ///
    /// The descriptor is kept when the status is SUCCESS and the payload
    /// holds a complete one.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than three bytes,
    /// [`ZdoError::InvalidData`] for an unknown status or a malformed
    /// descriptor.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let (status, nwk_addr_of_interest, descriptor) = read_rsp_header(data)?;
        let node_descriptor = if status == ZdpStatus::Success && descriptor.len() >= NodeDescriptor::WIRE_SIZE {
            Some(NodeDescriptor::parse(descriptor)?)
        } else {
            None
        };
        Ok(Self { node_descriptor, nwk_addr_of_interest, status })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let mut writer = write_rsp_header(buf, self.status, self.nwk_addr_of_interest)?;
        if let Some(descriptor) = self.node_descriptor {
            let len = descriptor.serialize(writer.tail())?;
            writer.skip(len)?;
        }
        Ok(writer.len())
    }
}

// ── Power_Desc (0x0003 / 0x8003) ───────────────────────────────

/// `Power_Desc_req`: `NWK_addr_of_interest(2)`.
pub type PowerDescReq = NodeDescReq;

/// `Power_Desc_rsp`: `status(1) | NWK_addr(2) | power_descriptor(2)`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PowerDescRsp {
    /// Short address of the device the descriptor describes.
    pub nwk_addr_of_interest: ShortAddress,
    /// The power descriptor, present on success.
    pub power_descriptor:     Option<PowerDescriptor>,
    /// Outcome of the request.
    pub status:               ZdpStatus,
}

impl PowerDescRsp {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        nwk_addr_of_interest: ShortAddress,
        power_descriptor: Option<PowerDescriptor>,
        status: ZdpStatus,
    ) -> Self {
        Self { nwk_addr_of_interest, power_descriptor, status }
    }

    /// Parse a `Power_Desc_rsp` payload.
    ///
    /// The descriptor is kept when the status is SUCCESS and the payload
    /// holds a complete one.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than three bytes,
    /// [`ZdoError::InvalidData`] for an unknown status.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let (status, nwk_addr_of_interest, descriptor) = read_rsp_header(data)?;
        let power_descriptor = if status == ZdpStatus::Success && descriptor.len() >= PowerDescriptor::WIRE_SIZE {
            Some(PowerDescriptor::parse(descriptor)?)
        } else {
            None
        };
        Ok(Self { nwk_addr_of_interest, power_descriptor, status })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub const fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let mut writer = write_rsp_header(buf, self.status, self.nwk_addr_of_interest)?;
        if let Some(descriptor) = self.power_descriptor {
            let len = descriptor.serialize(writer.tail())?;
            writer.skip(len)?;
        }
        Ok(writer.len())
    }
}

// ── Simple_Desc (0x0004 / 0x8004) ──────────────────────────────

/// `Simple_Desc_req`: `NWK_addr_of_interest(2) | endpoint(1)`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SimpleDescReq {
    /// Endpoint whose descriptor is requested.
    pub endpoint:             u8,
    /// Short address of the device whose descriptor is requested.
    pub nwk_addr_of_interest: ShortAddress,
}

impl SimpleDescReq {
    /// On-the-wire size in bytes.
    pub const SIZE: usize = 3;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(endpoint: u8, nwk_addr_of_interest: ShortAddress) -> Self {
        Self { endpoint, nwk_addr_of_interest }
    }

    /// Parse a `Simple_Desc_req` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than
    /// [`Self::SIZE`].
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let nwk_addr_of_interest = reader.short_address()?;
        Ok(Self { endpoint: reader.byte()?, nwk_addr_of_interest })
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
        writer.short_address(self.nwk_addr_of_interest)?;
        writer.byte(self.endpoint)?;
        Ok(writer.len())
    }
}

/// `Simple_Desc_rsp`: `status(1) | NWK_addr(2) | length(1) |
/// simple_descriptor(var)`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SimpleDescRsp {
    /// Short address of the device the descriptor describes.
    pub nwk_addr_of_interest: ShortAddress,
    /// The simple descriptor, present on success.
    pub simple_descriptor:    Option<SimpleDescriptor>,
    /// Outcome of the request.
    pub status:               ZdpStatus,
}

impl SimpleDescRsp {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        nwk_addr_of_interest: ShortAddress,
        simple_descriptor: Option<SimpleDescriptor>,
        status: ZdpStatus,
    ) -> Self {
        Self { nwk_addr_of_interest, simple_descriptor, status }
    }

    /// Parse a `Simple_Desc_rsp` payload.
    ///
    /// The descriptor is kept when its length is not 0 and the payload holds
    /// that many bytes.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than four bytes or
    /// the descriptor is truncated, [`ZdoError::InvalidData`] for an unknown
    /// status or a malformed descriptor.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        if data.len() < RSP_HEADER_LEN.saturating_add(1) {
            return Err(ZdoError::InvalidLength);
        }
        let (status, nwk_addr_of_interest, rest) = read_rsp_header(data)?;
        let mut reader = Reader::new(rest);
        let descriptor_len = reader.byte()?.widen();
        let simple_descriptor = reader
            .take(descriptor_len)
            .ok()
            .filter(|descriptor| !descriptor.is_empty())
            .map(SimpleDescriptor::parse)
            .transpose()?;
        Ok(Self { nwk_addr_of_interest, simple_descriptor, status })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() <= RSP_HEADER_LEN {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = write_rsp_header(buf, self.status, self.nwk_addr_of_interest)?;
        if let Some(descriptor) = self.simple_descriptor.as_ref() {
            // At most 8 + 2 · 2 · `MAX_CLUSTERS` = 72 bytes.
            writer.byte(descriptor.wire_size().truncate())?;
            let len = descriptor.serialize(writer.tail())?;
            writer.skip(len)?;
        } else {
            writer.byte(0)?;
        }
        Ok(writer.len())
    }
}

// ── Active_EP (0x0005 / 0x8005) ────────────────────────────────

/// `Active_EP_req`: `NWK_addr_of_interest(2)`.
pub type ActiveEpReq = NodeDescReq;

/// `Active_EP_rsp`: `status(1) | NWK_addr(2) | EP_count(1) | EP_list(N)`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ActiveEpRsp {
    /// The active endpoints.
    pub active_ep_list:       Vec<u8, MAX_ENDPOINT_LIST>,
    /// Short address of the device the list describes.
    pub nwk_addr_of_interest: ShortAddress,
    /// Outcome of the request.
    pub status:               ZdpStatus,
}

impl ActiveEpRsp {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        active_ep_list: Vec<u8, MAX_ENDPOINT_LIST>,
        nwk_addr_of_interest: ShortAddress,
        status: ZdpStatus,
    ) -> Self {
        Self { active_ep_list, nwk_addr_of_interest, status }
    }

    /// Parse an `Active_EP_rsp` payload, keeping the first 32 endpoints.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than its endpoint
    /// count announces, [`ZdoError::InvalidData`] for an unknown status.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let (status, nwk_addr_of_interest, active_ep_list) = parse_endpoint_list_rsp(data)?;
        Ok(Self { active_ep_list, nwk_addr_of_interest, status })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        serialize_endpoint_list_rsp(buf, self.status, self.nwk_addr_of_interest, &self.active_ep_list)
    }
}

// ── Match_Desc (0x0006 / 0x8006) ───────────────────────────────

/// `Match_Desc_req`.
///
/// ```text
/// NWK_addr(2) | profile_id(2) | num_in(1) | in_clusters(2·N) |
/// num_out(1) | out_clusters(2·M)
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MatchDescReq {
    /// Server (input) clusters to match.
    pub input_clusters:       Vec<u16, MAX_CLUSTERS>,
    /// Short address of the device to search, or a broadcast address.
    pub nwk_addr_of_interest: ShortAddress,
    /// Client (output) clusters to match.
    pub output_clusters:      Vec<u16, MAX_CLUSTERS>,
    /// Application profile to match.
    pub profile_id:           u16,
}

impl MatchDescReq {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        input_clusters: Vec<u16, MAX_CLUSTERS>,
        nwk_addr_of_interest: ShortAddress,
        output_clusters: Vec<u16, MAX_CLUSTERS>,
        profile_id: u16,
    ) -> Self {
        Self { input_clusters, nwk_addr_of_interest, output_clusters, profile_id }
    }

    /// Parse a `Match_Desc_req` payload, keeping the first 16 clusters of
    /// each list.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than its cluster
    /// counts announce.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        if data.len() < 5 {
            return Err(ZdoError::InvalidLength);
        }
        let mut reader = Reader::new(data);
        let nwk_addr_of_interest = reader.short_address()?;
        let profile_id = reader.u16()?;
        let input_count = reader.byte()?.widen::<usize>();
        let input_clusters = first_clusters(reader.take(input_count.saturating_mul(2))?);
        let output_count = reader.byte()?.widen::<usize>();
        let output_clusters = first_clusters(reader.take(output_count.saturating_mul(2))?);
        Ok(Self { input_clusters, nwk_addr_of_interest, output_clusters, profile_id })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the request does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let clusters = self.input_clusters.len().saturating_add(self.output_clusters.len());
        if buf.len() < clusters.saturating_mul(2).saturating_add(6) {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.short_address(self.nwk_addr_of_interest)?;
        writer.u16(self.profile_id)?;
        write_clusters(&mut writer, &self.input_clusters)?;
        write_clusters(&mut writer, &self.output_clusters)?;
        Ok(writer.len())
    }
}

/// `Match_Desc_rsp`: `status(1) | NWK_addr(2) | match_len(1) |
/// match_list(N)`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MatchDescRsp {
    /// The matching endpoints.
    pub match_list:           Vec<u8, MAX_ENDPOINT_LIST>,
    /// Short address of the device the list describes.
    pub nwk_addr_of_interest: ShortAddress,
    /// Outcome of the request.
    pub status:               ZdpStatus,
}

impl MatchDescRsp {
    /// A response with `status` for `nwk_addr_of_interest` that lists
    /// `match_list`.
    #[inline]
    #[must_use = "the response is only built"]
    pub const fn new(
        status: ZdpStatus,
        nwk_addr_of_interest: ShortAddress,
        match_list: Vec<u8, MAX_ENDPOINT_LIST>,
    ) -> Self {
        Self { match_list, nwk_addr_of_interest, status }
    }

    /// Parse a `Match_Desc_rsp` payload, keeping the first 32 endpoints.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than its endpoint
    /// count announces, [`ZdoError::InvalidData`] for an unknown status.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let (status, nwk_addr_of_interest, match_list) = parse_endpoint_list_rsp(data)?;
        Ok(Self { match_list, nwk_addr_of_interest, status })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        serialize_endpoint_list_rsp(buf, self.status, self.nwk_addr_of_interest, &self.match_list)
    }
}

// ── Shared field codecs ─────────────────────────────────────────

/// The first [`MAX_CLUSTERS`] cluster identifiers in `list` (two
/// little-endian bytes each); later ones are dropped.
fn first_clusters(list: &[u8]) -> Vec<u16, MAX_CLUSTERS> {
    list.as_chunks::<2>().0.iter().copied().map(u16::from_le_bytes).take(MAX_CLUSTERS).collect()
}

/// Parse `Status | NWKAddrOfInterest | Count | List(Count)`, keeping the
/// first [`MAX_ENDPOINT_LIST`] list entries.
///
/// # Errors
///
/// [`ZdoError::InvalidLength`] when `data` is shorter than four bytes or its
/// count announces, [`ZdoError::InvalidData`] for an unknown status.
fn parse_endpoint_list_rsp(data: &[u8]) -> Result<(ZdpStatus, ShortAddress, Vec<u8, MAX_ENDPOINT_LIST>), ZdoError> {
    if data.len() <= RSP_HEADER_LEN {
        return Err(ZdoError::InvalidLength);
    }
    let (status, nwk_addr_of_interest, rest) = read_rsp_header(data)?;
    let mut reader = Reader::new(rest);
    let count = reader.byte()?.widen::<usize>();
    let list = reader.take(count)?;
    Ok((status, nwk_addr_of_interest, list.iter().copied().take(MAX_ENDPOINT_LIST).collect()))
}

/// Parse `Status | NWKAddrOfInterest`, returning them and the bytes after
/// them.
///
/// # Errors
///
/// [`ZdoError::InvalidLength`] when `data` is shorter than three bytes,
/// [`ZdoError::InvalidData`] for an unknown status.
const fn read_rsp_header(data: &[u8]) -> Result<(ZdpStatus, ShortAddress, &[u8]), ZdoError> {
    if data.len() < RSP_HEADER_LEN {
        return Err(ZdoError::InvalidLength);
    }
    let mut reader = Reader::new(data);
    let status = read_status(&mut reader)?;
    let nwk_addr_of_interest = reader.short_address()?;
    Ok((status, nwk_addr_of_interest, reader.rest()))
}

/// Read a ZDP status byte.
///
/// # Errors
///
/// [`ZdoError::InvalidLength`] when the frame is exhausted,
/// [`ZdoError::InvalidData`] for an unknown status.
pub(crate) const fn read_status(reader: &mut Reader<'_>) -> Result<ZdpStatus, ZdoError> {
    ZdpStatus::from_u8(reader.byte()?).ok_or(ZdoError::InvalidData)
}

/// Serialize `Status | NWKAddrOfInterest | Count | List`.
///
/// # Errors
///
/// [`ZdoError::BufferTooSmall`] when the response does not fit `buf`.
const fn serialize_endpoint_list_rsp(
    buf: &mut [u8],
    status: ZdpStatus,
    nwk_addr_of_interest: ShortAddress,
    list: &[u8],
) -> Result<usize, ZdoError> {
    if buf.len() <= RSP_HEADER_LEN.saturating_add(list.len()) {
        return Err(ZdoError::BufferTooSmall);
    }
    let mut writer = write_rsp_header(buf, status, nwk_addr_of_interest)?;
    // At most `MAX_ENDPOINT_LIST` endpoints (asserted to fit a byte).
    writer.byte(list.len().truncate())?;
    writer.put(list)?;
    Ok(writer.len())
}

/// Start a response in `buf` with `Status | NWKAddrOfInterest`.
///
/// # Errors
///
/// [`ZdoError::BufferTooSmall`] when `buf` is shorter than three bytes.
const fn write_rsp_header(
    buf: &mut [u8],
    status: ZdpStatus,
    nwk_addr_of_interest: ShortAddress,
) -> Result<Writer<'_>, ZdoError> {
    let mut writer = Writer::new(buf);
    writer.byte(status.into())?;
    writer.short_address(nwk_addr_of_interest)?;
    Ok(writer)
}

#[cfg(test)]
mod addr_rsp_tests {
    //! PROTO-01: `NWK_addr_rsp` / `IEEE_addr_rsp` wire-length semantics
    //! (R22 05-3474-22 Table 2-92 / Figure 2-65, §2.4.3.1.1).
    //!
    //! Accepted structural forms (the parser does not check them against the
    //! request type or status; R22 omits the extension from Single and
    //! non-SUCCESS responses):
    //! * 11 octets — no association extension;
    //! * 12 octets — `NumAssocDev = 0` (no `StartIndex`, no list), the R22
    //!   Extended SUCCESS form with no associated devices;
    //! * `13 + 2·N` octets — `NumAssocDev = N ≥ 1` followed by `StartIndex` and
    //!   `N` 16-bit addresses (trailing octets are ignored).

    use super::*;
    use crate::ZDP_MAX_PAYLOAD;
    use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec as StdVec};
    use core::{iter, panic::AssertUnwindSafe};
    use std::panic::catch_unwind;

    const IEEE: IeeeAddress = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    const NWK: u16 = 0x1234;
    /// Short address of the first listed associated device.
    const FIRST_ASSOC: u16 = 0x2000;
    /// Octets of a response with the extension header and no list.
    const EXTENSION_HEADER_END: usize = 13;

    /// The parse result, or the message of the panic it raised.
    type Outcome = Result<Result<NwkAddrRsp, ZdoError>, String>;

    fn base() -> StdVec<u8> {
        let mut frame = StdVec::new();
        frame.push(u8::from(ZdpStatus::Success));
        frame.extend_from_slice(&IEEE);
        frame.extend_from_slice(&NWK.to_le_bytes());
        frame
    }

    fn with_entries(num: u8, start: u8, entries: u16) -> StdVec<u8> {
        let mut frame = base();
        frame.push(num);
        frame.push(start);
        for index in 0..entries {
            frame.extend_from_slice(&FIRST_ASSOC.strict_add(index).to_le_bytes());
        }
        frame
    }

    fn parse_catching(data: &[u8]) -> Outcome {
        catch_unwind(AssertUnwindSafe(|| NwkAddrRsp::parse(data))).map_err(|payload| {
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|message| String::from(*message)))
                .unwrap_or_default()
        })
    }

    /// Lengths 0..=14, every structurally distinct `NumAssocDev` value.
    #[test]
    fn nwk_addr_rsp_length_table_0_to_14() {
        let mut failures = StdVec::new();
        for len in 0_usize..=14 {
            let nums: &[u8] = if len > NwkAddrRsp::MIN_SIZE { &[0, 1, 2, 0x21, 0xFF] } else { &[0] };
            for &num in nums {
                let mut data = base();
                data.resize(len.max(NwkAddrRsp::MIN_SIZE), 0xAB);
                data.truncate(len);
                if let Some(count) = data.get_mut(NwkAddrRsp::MIN_SIZE) {
                    *count = num;
                }
                let outcome = parse_catching(&data);
                let description = format!("len={len:2} num=0x{num:02X} -> {outcome:?}");
                let ok = match (len, num, outcome) {
                    // NumAssocDev ≥ 1 needs StartIndex + 2·N octets; a frame of
                    // at most 14 octets can carry neither N = 1 (needs 15) nor
                    // more.
                    (0..=10, _, Ok(Err(ZdoError::InvalidLength))) | (12.., 1.., Ok(Err(_))) => true,
                    // NumAssocDev = 0 means "no associated devices": no list
                    // may be fabricated, whatever follows.
                    (11, _, Ok(Ok(rsp))) | (12.., 0, Ok(Ok(rsp))) => {
                        rsp.num_assoc_dev == 0 && rsp.assoc_dev_list.is_empty()
                    },
                    _ => false,
                };
                if !ok {
                    failures.push(description);
                }
            }
        }
        assert!(failures.is_empty(), "NWK_addr_rsp length table violations:\n{}", failures.join("\n"));
    }

    /// The 12-octet Extended/no-devices form is an accepted structural form.
    #[test]
    fn nwk_addr_rsp_parses_the_extended_response_without_associated_devices() {
        let mut data = base();
        data.push(0);
        let rsp = assert_ok!(NwkAddrRsp::parse(&data), "12-octet NumAssocDev=0 is an accepted structural form");
        assert_eq!(rsp.status, ZdpStatus::Success);
        assert_eq!(rsp.ieee_addr, IEEE);
        assert_eq!(rsp.nwk_addr, ShortAddress::new(NWK));
        assert_eq!(rsp.num_assoc_dev, 0);
        assert!(rsp.assoc_dev_list.is_empty());
    }

    /// Positive controls: exactly base length, and complete extension frames.
    #[test]
    fn nwk_addr_rsp_parses_complete_frames() {
        let rsp = assert_ok!(NwkAddrRsp::parse(&base()));
        assert_eq!((rsp.num_assoc_dev, rsp.assoc_dev_list.len()), (0, 0));

        for count in [1_u8, 2, 5, 32] {
            let data = with_entries(count, 7, count.into());
            assert_eq!(data.len(), EXTENSION_HEADER_END.strict_add(usize::from(count).strict_mul(2)));
            let parsed = assert_ok!(NwkAddrRsp::parse(&data));
            assert_eq!(parsed.num_assoc_dev, count);
            assert_eq!(parsed.start_index, 7);
            assert_eq!(parsed.assoc_dev_list.len(), usize::from(count));
            assert_eq!(parsed.assoc_dev_list.first(), Some(&ShortAddress::new(FIRST_ASSOC)));
        }
    }

    /// A complete extension header (`NumAssocDev` + `StartIndex`) with a
    /// missing, partial or short list is truncated and must not be silently
    /// accepted.
    #[test]
    fn nwk_addr_rsp_rejects_a_list_shorter_than_num_assoc_dev() {
        let cases: &[(u8, u16, usize)] = &[
            (1, 0, 0), // 13 octets: header only
            (1, 0, 1), // 14 octets: half an address
            (2, 1, 0), // 15 octets: one of two addresses
            (3, 2, 1), // 18 octets: two and a half of three
            (0xFF, 4, 0),
        ];
        let mut failures = StdVec::new();
        for &(num, entries, extra) in cases {
            let mut data = with_entries(num, 0, entries);
            data.extend(iter::repeat_n(0xCD, extra));
            let outcome = parse_catching(&data);
            if !matches!(outcome, Ok(Err(_))) {
                failures
                    .push(format!("num={num} entries={entries} (+{extra} octet) len={} -> {outcome:?}", data.len()));
            }
        }
        assert!(failures.is_empty(), "truncated association lists were accepted:\n{}", failures.join("\n"));
    }

    /// A count the fixed-capacity list cannot hold must never be reported
    /// as a successfully parsed (but silently shortened) list.
    #[test]
    fn nwk_addr_rsp_never_silently_drops_entries_beyond_capacity() {
        let mut failures = StdVec::new();
        for count in [33_u8, 57, 0xFF] {
            let data = with_entries(count, 0, count.into());
            match parse_catching(&data) {
                Ok(Err(_)) => {},
                Ok(Ok(rsp)) if rsp.assoc_dev_list.len() == usize::from(count) => {},
                other => failures.push(format!(
                    "num={count} len={} -> list.len()={:?}",
                    data.len(),
                    other.map(|parsed| parsed.map(|rsp| rsp.assoc_dev_list.len()))
                )),
            }
        }
        assert!(failures.is_empty(), "entries beyond capacity were silently dropped:\n{}", failures.join("\n"));
    }

    /// Capacity is the largest list one unfragmented frame can carry (43,
    /// unsecured); at capacity every entry is kept, above it the frame is
    /// rejected explicitly instead of being shortened.
    #[test]
    fn nwk_addr_rsp_capacity_is_the_largest_single_frame_list() {
        let secured_max = ZDP_MAX_PAYLOAD.strict_sub(EXTENSION_HEADER_END).strict_sub(1).div_euclid(2);
        assert_eq!(secured_max, 34);
        assert_eq!(NWK_ADDR_RSP_MAX_ASSOC_DEV, 43);
        // TSN + largest list fills the unsecured ASDU; one more entry would
        // not.
        assert_eq!(
            EXTENSION_HEADER_END.strict_add(1).strict_add(NWK_ADDR_RSP_MAX_ASSOC_DEV.strict_mul(2)),
            ZDP_MAX_RX_PAYLOAD
        );
        for entries in [secured_max, NWK_ADDR_RSP_MAX_ASSOC_DEV] {
            let count = assert_ok!(u8::try_from(entries));
            let data = with_entries(count, 3, count.into());
            let rsp = assert_ok!(NwkAddrRsp::parse(&data));
            assert_eq!(usize::from(rsp.num_assoc_dev), entries);
            assert_eq!(rsp.assoc_dev_list.len(), entries);
            assert_eq!(
                rsp.assoc_dev_list.last(),
                Some(&ShortAddress::new(FIRST_ASSOC.strict_add(count.into()).strict_sub(1)))
            );
        }
        let over = assert_ok!(u8::try_from(NWK_ADDR_RSP_MAX_ASSOC_DEV.strict_add(1)));
        assert!(matches!(NwkAddrRsp::parse(&with_entries(over, 0, over.into())), Err(ZdoError::InvalidData)));
        // A truncated over-capacity frame reports the truncation first.
        assert!(matches!(
            NwkAddrRsp::parse(&with_entries(over, 0, u16::from(over).strict_sub(1))),
            Err(ZdoError::InvalidLength)
        ));
    }

    /// The parser intentionally checks structure identically for every
    /// status: it accepts the same structural forms for non-SUCCESS statuses
    /// even though R22 omits the extension there, leaving status semantics to
    /// the caller. Trailing octets after the declared list (or after a zero
    /// count) are ignored.
    #[test]
    fn nwk_addr_rsp_structure_is_status_independent_and_ignores_trailing_octets() {
        let mut data = with_entries(2, 9, 2);
        data.extend_from_slice(&[0xEE, 0xEE, 0xEE]);
        let rsp = assert_ok!(NwkAddrRsp::parse(&data));
        assert_eq!(rsp.assoc_dev_list.len(), 2);
        assert_eq!(rsp.start_index, 9);

        let mut zero = with_entries(0, 5, 0);
        zero.extend_from_slice(&[0x01, 0x02]);
        let rsp_without_devices = assert_ok!(NwkAddrRsp::parse(&zero));
        assert_eq!((rsp_without_devices.num_assoc_dev, rsp_without_devices.start_index), (0, 5));
        assert!(rsp_without_devices.assoc_dev_list.is_empty());

        for status in [ZdpStatus::DeviceNotFound, ZdpStatus::InvRequestType] {
            let mut complete = with_entries(1, 0, 1);
            *assert_some!(complete.first_mut()) = status.into();
            assert_eq!(assert_ok!(NwkAddrRsp::parse(&complete)).status, status);
            let mut truncated = with_entries(1, 0, 0);
            *assert_some!(truncated.first_mut()) = status.into();
            assert!(matches!(NwkAddrRsp::parse(&truncated), Err(ZdoError::InvalidLength)));
        }
    }

    /// Arbitrary short byte strings never panic: exhaustive over every
    /// length 0..=16 × every `NumAssocDev` value × boundary fillers, plus a
    /// seeded random sweep up to 48 octets.
    #[test]
    fn nwk_addr_rsp_parse_never_panics_on_arbitrary_short_input() {
        let mut panics: BTreeMap<usize, (u32, String)> = BTreeMap::default();
        let mut record = |data: &[u8]| {
            if let Err(message) = parse_catching(data) {
                let entry = panics.entry(data.len()).or_insert((0, message));
                entry.0 = entry.0.strict_add(1);
            }
        };
        for len in 0_usize..=16 {
            for fill in [0x00_u8, 0x01, 0x7F, 0xFF] {
                for num in 0_u8..=255 {
                    let mut data = vec![fill; len];
                    if let Some(count) = data.get_mut(NwkAddrRsp::MIN_SIZE) {
                        *count = num;
                    }
                    record(&data);
                }
            }
        }
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = || {
            seed ^= seed << 13_u32;
            seed ^= seed >> 7_u32;
            seed ^= seed << 17_u32;
            seed
        };
        for _ in 0_u32..20_000 {
            let len = usize::try_from(next().rem_euclid(49)).unwrap_or_default();
            let data: StdVec<u8> = iter::repeat_with(|| next().truncate()).take(len).collect();
            record(&data);
        }
        assert!(panics.is_empty(), "NwkAddrRsp::parse panicked (len -> (count, first message)): {panics:#?}");
    }
}
