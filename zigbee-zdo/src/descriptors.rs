//! Zigbee node, power, simple, complex, and user descriptors.
//!
//! Each descriptor type has `serialize` / `parse` methods that operate on
//! raw byte slices using little-endian encoding per the Zigbee PRO R22 spec.

use crate::{
    ZdoError,
    codec::{Reader, Writer},
};
use heapless::Vec;

/// Maximum input/output clusters in a [`SimpleDescriptor`].
pub const MAX_CLUSTERS: usize = 16;

/// Stack Compliance Revision advertised by this stack.
///
/// Zigbee Core R22 (revision 22) is the specification this stack implements,
/// and R22 §2.3.2.3.10 requires the revision to be advertised in Node
/// Descriptor server-mask bits 9..=15. A device that leaves the field at 0 is
/// treated as pre-R21 by certified coordinators, which disables R21+ join and
/// security behaviour.
pub const STACK_COMPLIANCE_REVISION: u8 = 22;

/// Capacity of a [`ComplexDescriptor`] in bytes.
const COMPLEX_DESCRIPTOR_CAPACITY: usize = 64;

/// Capacity of a [`UserDescriptor`] in characters.
const USER_DESCRIPTOR_CAPACITY: usize = 16;

// A cluster or character count goes on the wire as one byte.
const _: () =
    assert!(MAX_CLUSTERS <= 0xFF && USER_DESCRIPTOR_CAPACITY <= 0xFF, "a cluster or character count is one byte");

/// Bit position of the Stack Compliance Revision in the server mask.
const STACK_REVISION_SHIFT: u32 = 9;

// ── Logical type (3 bits, Node Descriptor) ──────────────────────

/// Zigbee logical device type (3-bit field in the Node Descriptor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum LogicalType {
    /// The PAN coordinator.
    Coordinator = 0x00,
    /// A router.
    Router      = 0x01,
    /// An end device.
    EndDevice   = 0x02,
}

impl LogicalType {
    /// The logical type in the low three bits of `val`, if they name one.
    #[inline]
    #[must_use = "the code is only decoded"]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val & 0x07 {
            0x00 => Some(Self::Coordinator),
            0x01 => Some(Self::Router),
            0x02 => Some(Self::EndDevice),
            _ => None,
        }
    }
}

const impl From<LogicalType> for u8 {
    /// The 3-bit logical type field on the wire.
    #[inline]
    fn from(logical_type: LogicalType) -> Self {
        match logical_type {
            LogicalType::Coordinator => 0x00,
            LogicalType::Router => 0x01,
            LogicalType::EndDevice => 0x02,
        }
    }
}

// ── Node Descriptor (13 bytes on the wire) ──────────────────────

/// Node Descriptor (Zigbee spec Table 2-33).
///
/// ```text
/// Byte 0:  logical_type(3) | complex_avail(1) | user_avail(1) | aps_flags(3)
/// Byte 1:  frequency_band(5) | reserved(3)
/// Byte 2:  mac_capabilities
/// Bytes 3-4:  manufacturer_code (LE)
/// Byte 5:  max_buffer_size
/// Bytes 6-7:  max_incoming_transfer (LE)
/// Bytes 8-9:  server_mask (LE)
/// Bytes 10-11: max_outgoing_transfer (LE)
/// Byte 12: descriptor_capabilities
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeDescriptor {
    /// Deprecated APS flags (bits 5-7 of byte 0). Usually 0.
    pub aps_flags:               u8,
    /// Whether the node has a complex descriptor.
    pub complex_desc_available:  bool,
    /// Descriptor capability flags.
    pub descriptor_capabilities: u8,
    /// 5-bit bitmask: bit 3 = 2.4 GHz.
    pub frequency_band:          u8,
    /// Logical device type.
    pub logical_type:            LogicalType,
    /// MAC capability flags byte.
    pub mac_capabilities:        u8,
    /// Manufacturer code allocated by the Connectivity Standards Alliance.
    pub manufacturer_code:       u16,
    /// Largest NSDU the node can take in one frame.
    pub max_buffer_size:         u8,
    /// Largest ASDU the node can receive, fragmented or not.
    pub max_incoming_transfer:   u16,
    /// Largest ASDU the node can send, fragmented or not.
    pub max_outgoing_transfer:   u16,
    /// Server mask (Primary Trust Center, Backup Trust Center, …).
    pub server_mask:             u16,
    /// Whether the node has a user descriptor.
    pub user_desc_available:     bool,
}

impl Default for NodeDescriptor {
    #[inline]
    fn default() -> Self {
        Self {
            logical_type:            LogicalType::EndDevice,
            complex_desc_available:  false,
            user_desc_available:     false,
            aps_flags:               0,
            frequency_band:          0x08, // 2.4 GHz
            mac_capabilities:        0x80, // AllocateAddress(bit7) only; RxOnWhenIdle set by builder
            manufacturer_code:       0,
            max_buffer_size:         127,
            max_incoming_transfer:   127,
            server_mask:             0,
            max_outgoing_transfer:   127,
            descriptor_capabilities: 0,
        }
    }
}

impl NodeDescriptor {
    /// Widest stack compliance revision the 7-bit field can carry.
    pub const MAX_STACK_REVISION: u8 = 0x7F;
    /// Backup Binding Table Cache (bit 3).
    pub const SERVER_BACKUP_BINDING_CACHE: u16 = 1 << 3;
    /// Backup Discovery Cache (bit 5).
    pub const SERVER_BACKUP_DISCOVERY_CACHE: u16 = 1 << 5;
    /// Backup Trust Center (bit 1).
    pub const SERVER_BACKUP_TRUST_CENTER: u16 = 1 << 1;
    /// Network Manager (bit 6).
    pub const SERVER_NETWORK_MANAGER: u16 = 1 << 6;
    /// Primary Binding Table Cache (bit 2).
    pub const SERVER_PRIMARY_BINDING_CACHE: u16 = 1 << 2;
    /// Primary Discovery Cache (bit 4).
    pub const SERVER_PRIMARY_DISCOVERY_CACHE: u16 = 1 << 4;
    /// Primary Trust Center (bit 0; the server mask bits are R22 Table 2-34).
    pub const SERVER_PRIMARY_TRUST_CENTER: u16 = 1 << 0;
    /// Mask of the advertised server services (bits 0..=6). Bits 7-8 are
    /// reserved and must stay clear.
    pub const SERVER_SERVICE_MASK: u16 = 0x007F;
    /// Mask of the Stack Compliance Revision field (bits 9..=15).
    ///
    /// R22 Table 2-34 gives the field seven bits (9..=15), not six: bit 15 is
    /// part of the revision, not a reserved bit. Extracting only six bits
    /// truncates the revision a peer advertises.
    pub const SERVER_STACK_REVISION_MASK: u16 = 0xFE00;
    /// On-the-wire size in bytes.
    pub const WIRE_SIZE: usize = 13;

    /// Parse from a byte slice.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than
    /// [`Self::WIRE_SIZE`], [`ZdoError::InvalidData`] for a reserved logical
    /// type.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let flags = reader.byte()?;
        let band = reader.byte()?;
        let mac_capabilities = reader.byte()?;
        let manufacturer_code = reader.u16()?;
        let max_buffer_size = reader.byte()?;
        let max_incoming_transfer = reader.u16()?;
        let server_mask = reader.u16()?;
        let max_outgoing_transfer = reader.u16()?;
        let descriptor_capabilities = reader.byte()?;
        Ok(Self {
            aps_flags: band & 0x07,
            complex_desc_available: flags & 0x08 != 0,
            descriptor_capabilities,
            frequency_band: (band >> 3_u32) & 0x1F,
            logical_type: LogicalType::from_u8(flags & 0x07).ok_or(ZdoError::InvalidData)?,
            mac_capabilities,
            manufacturer_code,
            max_buffer_size,
            max_incoming_transfer,
            max_outgoing_transfer,
            server_mask,
            user_desc_available: flags & 0x10 != 0,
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
        // Byte 0: logical_type(0-2) | complex_desc(3) | user_desc(4) |
        // reserved(5-7)
        writer.byte(
            (u8::from(self.logical_type) & 0x07)
                | if self.complex_desc_available { 0x08 } else { 0 }
                | if self.user_desc_available { 0x10 } else { 0 },
        )?;
        // Byte 1: aps_flags(0-2) | frequency_band(3-7)  [Zigbee spec Table
        // 2.29]
        writer.byte((self.aps_flags & 0x07) | ((self.frequency_band & 0x1F) << 3_u32))?;
        writer.byte(self.mac_capabilities)?;
        writer.u16(self.manufacturer_code)?;
        writer.byte(self.max_buffer_size)?;
        writer.u16(self.max_incoming_transfer)?;
        writer.u16(self.server_mask)?;
        writer.u16(self.max_outgoing_transfer)?;
        writer.byte(self.descriptor_capabilities)?;
        Ok(writer.len())
    }

    /// Build a server mask from service bits and a stack compliance revision.
    ///
    /// Reserved bits 7-8 are forced clear, and the revision is clamped to the
    /// seven bits the field actually has.
    #[inline]
    #[must_use = "the mask is only built"]
    pub const fn server_mask(services: u16, stack_revision: u8) -> u16 {
        (services & Self::SERVER_SERVICE_MASK)
            | ((stack_revision & Self::MAX_STACK_REVISION).widen::<u16>() << STACK_REVISION_SHIFT)
                & Self::SERVER_STACK_REVISION_MASK
    }

    /// Replace the stack compliance revision, leaving the service bits intact.
    #[inline]
    pub const fn set_stack_revision(&mut self, stack_revision: u8) {
        self.server_mask = Self::server_mask(self.server_mask, stack_revision);
    }

    /// Zigbee stack compliance revision encoded in server-mask bits 9..=15.
    #[inline]
    #[must_use = "the revision is only read"]
    pub const fn stack_revision(&self) -> u8 {
        (self.server_mask >> STACK_REVISION_SHIFT).truncate::<u8>() & Self::MAX_STACK_REVISION
    }

    /// It with `aps_flags` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_aps_flags(mut self, value: u8) -> Self {
        self.aps_flags = value;
        self
    }

    /// It with `complex_desc_available` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_complex_desc_available(mut self, value: bool) -> Self {
        self.complex_desc_available = value;
        self
    }

    /// It with `descriptor_capabilities` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_descriptor_capabilities(mut self, value: u8) -> Self {
        self.descriptor_capabilities = value;
        self
    }

    /// It with `frequency_band` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_frequency_band(mut self, value: u8) -> Self {
        self.frequency_band = value;
        self
    }

    /// It with `logical_type` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_logical_type(mut self, value: LogicalType) -> Self {
        self.logical_type = value;
        self
    }

    /// It with `mac_capabilities` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_mac_capabilities(mut self, value: u8) -> Self {
        self.mac_capabilities = value;
        self
    }

    /// It with `manufacturer_code` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_manufacturer_code(mut self, value: u16) -> Self {
        self.manufacturer_code = value;
        self
    }

    /// It with `max_buffer_size` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_max_buffer_size(mut self, value: u8) -> Self {
        self.max_buffer_size = value;
        self
    }

    /// It with `max_incoming_transfer` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_max_incoming_transfer(mut self, value: u16) -> Self {
        self.max_incoming_transfer = value;
        self
    }

    /// It with `max_outgoing_transfer` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_max_outgoing_transfer(mut self, value: u16) -> Self {
        self.max_outgoing_transfer = value;
        self
    }

    /// It with `server_mask` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_server_mask(mut self, value: u16) -> Self {
        self.server_mask = value;
        self
    }

    /// Builder-style [`Self::set_stack_revision`].
    #[inline]
    #[must_use = "the descriptor is returned, not changed in place"]
    pub const fn with_stack_revision(mut self, stack_revision: u8) -> Self {
        self.set_stack_revision(stack_revision);
        self
    }

    /// It with `user_desc_available` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_user_desc_available(mut self, value: bool) -> Self {
        self.user_desc_available = value;
        self
    }
}

// ── Power Descriptor (2 bytes on the wire) ──────────────────────

/// Power Descriptor (Zigbee spec Table 2-35).
///
/// ```text
/// Byte 0:  current_power_mode(4) | available_power_sources(4)
/// Byte 1:  current_power_source(4) | current_power_level(4)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PowerDescriptor {
    /// Available power sources (4-bit bitmask).
    pub available_power_sources: u8,
    /// Current power source level (4 bits).
    pub current_power_level:     u8,
    /// Current power mode (4 bits).
    pub current_power_mode:      u8,
    /// Current power source (4-bit bitmask).
    pub current_power_source:    u8,
}

impl Default for PowerDescriptor {
    #[inline]
    fn default() -> Self {
        Self {
            current_power_mode:      0,
            available_power_sources: 0x01, // constant (mains)
            current_power_source:    0x01,
            current_power_level:     0x0C, // 100%
        }
    }
}

impl PowerDescriptor {
    /// On-the-wire size in bytes.
    pub const WIRE_SIZE: usize = 2;

    /// Parse from a byte slice.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than
    /// [`Self::WIRE_SIZE`].
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let [mode, source] = Reader::new(data).array()?;
        Ok(Self {
            available_power_sources: (mode >> 4_u32) & 0x0F,
            current_power_level:     (source >> 4_u32) & 0x0F,
            current_power_mode:      mode & 0x0F,
            current_power_source:    source & 0x0F,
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
        let mut writer = Writer::new(buf);
        writer.put(&[
            (self.current_power_mode & 0x0F) | ((self.available_power_sources & 0x0F) << 4_u32),
            (self.current_power_source & 0x0F) | ((self.current_power_level & 0x0F) << 4_u32),
        ])?;
        Ok(writer.len())
    }
}

// ── Simple Descriptor (variable length) ─────────────────────────

/// Simple Descriptor (Zigbee spec Table 2-36).
///
/// ```text
/// Byte 0:       endpoint
/// Bytes 1-2:    profile_id (LE)
/// Bytes 3-4:    device_id (LE)
/// Byte 5:       device_version(4) | reserved(4)
/// Byte 6:       input_cluster_count (N)
/// Bytes 7..:    input_cluster_list (2·N bytes, LE each)
/// Next byte:    output_cluster_count (M)
/// Following:    output_cluster_list (2·M bytes, LE each)
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SimpleDescriptor {
    /// Application device identifier.
    pub device_id:       u16,
    /// Application device version (4 bits).
    pub device_version:  u8,
    /// Endpoint the descriptor describes.
    pub endpoint:        u8,
    /// Server (input) clusters of the endpoint.
    pub input_clusters:  Vec<u16, MAX_CLUSTERS>,
    /// Client (output) clusters of the endpoint.
    pub output_clusters: Vec<u16, MAX_CLUSTERS>,
    /// Application profile identifier.
    pub profile_id:      u16,
}

impl SimpleDescriptor {
    /// Minimum size with zero clusters: endpoint(1) + profile(2) + device(2) +
    /// version(1) + `in_count`(1) + `out_count`(1) = 8.
    pub const MIN_WIRE_SIZE: usize = 8;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        device_id: u16,
        device_version: u8,
        endpoint: u8,
        input_clusters: Vec<u16, MAX_CLUSTERS>,
        output_clusters: Vec<u16, MAX_CLUSTERS>,
        profile_id: u16,
    ) -> Self {
        Self { device_id, device_version, endpoint, input_clusters, output_clusters, profile_id }
    }

    /// Parse from a byte slice.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than the cluster
    /// counts announce, [`ZdoError::InvalidData`] when a cluster list is
    /// longer than [`MAX_CLUSTERS`].
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        if data.len() < Self::MIN_WIRE_SIZE {
            return Err(ZdoError::InvalidLength);
        }
        let mut reader = Reader::new(data);
        let endpoint = reader.byte()?;
        let profile_id = reader.u16()?;
        let device_id = reader.u16()?;
        let device_version = reader.byte()? & 0x0F;
        let input = cluster_list(&mut reader)?;
        // The output count must follow the input list before the input list
        // is checked against the capacity.
        if reader.rest().is_empty() {
            return Err(ZdoError::InvalidLength);
        }
        let input_clusters = clusters(input)?;
        let output_clusters = clusters(cluster_list(&mut reader)?)?;
        Ok(Self { device_id, device_version, endpoint, input_clusters, output_clusters, profile_id })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` is shorter than
    /// [`Self::wire_size`].
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() < self.wire_size() {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        writer.byte(self.endpoint)?;
        writer.u16(self.profile_id)?;
        writer.u16(self.device_id)?;
        writer.byte(self.device_version & 0x0F)?;
        write_clusters(&mut writer, &self.input_clusters)?;
        write_clusters(&mut writer, &self.output_clusters)?;
        Ok(writer.len())
    }

    /// Calculate the serialized size.
    #[inline]
    #[must_use = "the size is only computed"]
    pub const fn wire_size(&self) -> usize {
        Self::MIN_WIRE_SIZE
            .saturating_add(self.input_clusters.len().saturating_add(self.output_clusters.len()).saturating_mul(2))
    }
}

// ── Complex Descriptor (simplified) ─────────────────────────────

/// Simplified Complex Descriptor.
///
/// The full Complex Descriptor is a list of compressed XML tags; we store
/// the raw bytes and expose a length.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ComplexDescriptor {
    /// The raw descriptor bytes.
    pub data: Vec<u8, COMPLEX_DESCRIPTOR_CAPACITY>,
}

impl ComplexDescriptor {
    /// Parse from a byte slice: every byte belongs to the descriptor.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidData`] when `data` is longer than 64 bytes.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        if data.len() > COMPLEX_DESCRIPTOR_CAPACITY {
            return Err(ZdoError::InvalidData);
        }
        Ok(Self { data: data.iter().copied().collect() })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the descriptor does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        let mut writer = Writer::new(buf);
        writer.put(&self.data)?;
        Ok(writer.len())
    }
}

// ── User Descriptor (≤ 16 ASCII characters) ─────────────────────

/// User Descriptor — up to 16 characters of user-settable text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct UserDescriptor {
    /// The characters of the descriptor.
    pub data: Vec<u8, USER_DESCRIPTOR_CAPACITY>,
}

impl UserDescriptor {
    /// Parse a length byte and that many characters.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when `data` is shorter than its length
    /// byte announces, [`ZdoError::InvalidData`] when the text is longer than
    /// 16 characters.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let mut reader = Reader::new(data);
        let len = reader.byte()?;
        let text = reader.take(len.widen())?;
        if text.len() > USER_DESCRIPTOR_CAPACITY {
            return Err(ZdoError::InvalidData);
        }
        Ok(Self { data: text.iter().copied().collect() })
    }

    /// Serialize the length byte and the characters into `buf`, returning
    /// the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the descriptor does not fit `buf`.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZdoError> {
        if buf.len() <= self.data.len() {
            return Err(ZdoError::BufferTooSmall);
        }
        let mut writer = Writer::new(buf);
        // At most `USER_DESCRIPTOR_CAPACITY` characters (asserted to fit a
        // byte).
        writer.byte(self.data.len().truncate())?;
        writer.put(&self.data)?;
        Ok(writer.len())
    }
}

// ── Cluster lists ───────────────────────────────────────────────

/// Read a cluster count and that many little-endian cluster identifiers, as
/// raw bytes.
const fn cluster_list<'data>(reader: &mut Reader<'data>) -> Result<&'data [u8], ZdoError> {
    let count = reader.byte()?;
    reader.take(count.widen::<usize>().saturating_mul(2))
}

/// The cluster identifiers in `list` (two little-endian bytes each).
///
/// # Errors
///
/// [`ZdoError::InvalidData`] when there are more than `N`.
pub(crate) fn clusters<const N: usize>(list: &[u8]) -> Result<Vec<u16, N>, ZdoError> {
    let (pairs, _) = list.as_chunks::<2>();
    if pairs.len() > N {
        return Err(ZdoError::InvalidData);
    }
    Ok(pairs.iter().copied().map(u16::from_le_bytes).collect())
}

/// Write the count of `clusters`, then each cluster identifier
/// little-endian.
///
/// # Errors
///
/// [`ZdoError::BufferTooSmall`] when they do not fit.
pub(crate) fn write_clusters(writer: &mut Writer<'_>, clusters: &[u16]) -> Result<(), ZdoError> {
    // A cluster list holds at most `MAX_CLUSTERS` (asserted to fit a byte).
    writer.byte(clusters.len().truncate())?;
    for cluster in clusters {
        writer.u16(*cluster)?;
    }
    Ok(())
}
