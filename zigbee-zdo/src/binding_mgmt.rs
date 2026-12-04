//! Bind / Unbind management (ZDP clusters 0x0021–0x0022 / 0x8021–0x8022).
//!
//! The bind request carries a full binding-table entry definition; the
//! response is a single status byte.

use crate::{
    ZdoError,
    ZdpStatus,
    codec::{Reader, Writer},
};
use zigbee_types::IeeeAddress;

// ── Bind target ─────────────────────────────────────────────────

/// Destination address mode inside a Bind/Unbind request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum BindDstMode {
    /// 16-bit group address (no endpoint).
    Group    = 0x01,
    /// 64-bit IEEE address + endpoint.
    Extended = 0x03,
}

const impl From<BindDstMode> for u8 {
    /// The `DstAddrMode` field on the wire.
    #[inline]
    fn from(mode: BindDstMode) -> Self {
        match mode {
            BindDstMode::Group => 0x01,
            BindDstMode::Extended => 0x03,
        }
    }
}

/// Bind destination — either a group address or an IEEE address + endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindTarget {
    /// A 16-bit group address.
    Group(u16),
    /// An endpoint of a device named by its IEEE address.
    Unicast {
        /// IEEE address of the destination device.
        dst_addr:     IeeeAddress,
        /// Destination endpoint.
        dst_endpoint: u8,
    },
}

// ── Bind_req / Unbind_req (0x0021, 0x0022) ─────────────────────

/// `Bind_req` / `Unbind_req` payload (identical layout).
///
/// ```text
/// src_addr(8) | src_endpoint(1) | cluster_id(2) | dst_addr_mode(1) |
/// dst_addr(2 or 8) | [dst_endpoint(1)]
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BindReq {
    /// Cluster the binding is for.
    pub cluster_id:   u16,
    /// Destination of the binding.
    pub dst:          BindTarget,
    /// IEEE address of the binding's source device.
    pub src_addr:     IeeeAddress,
    /// Source endpoint of the binding.
    pub src_endpoint: u8,
}

impl BindReq {
    /// Minimum size (group destination): 8+1+2+1+2 = 14 bytes.
    pub const MIN_SIZE: usize = 14;

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(cluster_id: u16, dst: BindTarget, src_addr: IeeeAddress, src_endpoint: u8) -> Self {
        Self { cluster_id, dst, src_addr, src_endpoint }
    }

    /// Parse a `Bind_req` / `Unbind_req` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the payload is shorter than its
    /// destination mode needs, [`ZdoError::InvalidData`] for a reserved
    /// destination mode.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        if data.len() < Self::MIN_SIZE {
            return Err(ZdoError::InvalidLength);
        }
        let mut reader = Reader::new(data);
        let src_addr = reader.array()?;
        let src_endpoint = reader.byte()?;
        let cluster_id = reader.u16()?;
        let dst = match reader.byte()? {
            0x01 => BindTarget::Group(reader.u16()?),
            0x03 => BindTarget::Unicast { dst_addr: reader.array()?, dst_endpoint: reader.byte()? },
            _ => return Err(ZdoError::InvalidData),
        };
        Ok(Self { cluster_id, dst, src_addr, src_endpoint })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when `buf` cannot hold the request.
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

    /// The size of the request on the wire: [`Self::MIN_SIZE`] for a group
    /// destination, seven bytes more for an IEEE address and endpoint.
    const fn wire_size(&self) -> usize {
        match self.dst {
            BindTarget::Group(_) => Self::MIN_SIZE,
            BindTarget::Unicast { dst_addr: _, dst_endpoint: _ } => 21,
        }
    }
}

/// `Unbind_req` is identical in layout to `Bind_req`.
pub type UnbindReq = BindReq;

// ── Bind_rsp / Unbind_rsp (0x8021, 0x8022) ─────────────────────

/// `Bind_rsp` / `Unbind_rsp` — single status byte.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct BindRsp {
    /// Outcome of the request.
    pub status: ZdpStatus,
}

impl BindRsp {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(status: ZdpStatus) -> Self { Self { status } }

    /// Parse a `Bind_rsp` / `Unbind_rsp` payload.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] for an empty payload,
    /// [`ZdoError::InvalidData`] for an unknown status.
    #[inline]
    pub const fn parse(data: &[u8]) -> Result<Self, ZdoError> {
        let status = Reader::new(data).byte()?;
        Ok(Self { status: ZdpStatus::from_u8(status).ok_or(ZdoError::InvalidData)? })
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

/// `Unbind_rsp` is identical to `Bind_rsp`.
pub type UnbindRsp = BindRsp;
