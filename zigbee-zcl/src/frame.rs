//! ZCL frame parsing and serialization.
//!
//! A ZCL frame consists of a header (frame control, optional manufacturer code,
//! sequence number, command ID) followed by a variable-length payload.

use crate::{ClusterDirection, CommandId, ZclStatus, foundation};

/// Maximum ZCL payload size (conservative for Zigbee frames).
pub const MAX_ZCL_PAYLOAD: usize = 128;

/// ZCL frame type encoded in bits 0–1 of frame control.
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ZclFrameType {
    /// Global (foundation) command.
    Global          = 0x00,
    /// Cluster-specific command.
    ClusterSpecific = 0x01,
}

impl ZclFrameType {
    /// The frame type in bits 0–1 of the frame control `val`, or `None` for
    /// the reserved values 0b10/0b11.
    #[inline]
    #[must_use = "the frame type is only decoded"]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val & 0x03 {
            0x00 => Some(Self::Global),
            0x01 => Some(Self::ClusterSpecific),
            _ => None,
        }
    }
}

const impl From<ZclFrameType> for u8 {
    /// The frame type field of the frame control.
    #[inline]
    fn from(frame_type: ZclFrameType) -> Self {
        match frame_type {
            ZclFrameType::Global => 0x00,
            ZclFrameType::ClusterSpecific => 0x01,
        }
    }
}

/// Parsed ZCL frame header.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ZclFrameHeader {
    /// Command identifier.
    pub command_id:        CommandId,
    /// Raw frame control byte.
    pub frame_control:     u8,
    /// Optional manufacturer code (present when bit 2 of `frame_control` is
    /// set).
    pub manufacturer_code: Option<u16>,
    /// Transaction sequence number.
    pub seq_number:        u8,
}

impl ZclFrameHeader {
    /// Frame control: the command goes from the server to the client.
    const FC_DIRECTION: u8 = 1 << 3;
    /// Frame control: no Default Response for a successful command.
    const FC_DISABLE_DEFAULT_RESPONSE: u8 = 1 << 4;
    /// Frame control: the frame type field (bits 0–1).
    const FC_FRAME_TYPE_MASK: u8 = 0x03;
    /// Frame control: a manufacturer code follows the frame control.
    const FC_MANUFACTURER_SPECIFIC: u8 = 1 << 2;

    /// Build a new frame-control byte from its components.
    #[inline]
    #[must_use = "the frame control is only built"]
    pub const fn build_frame_control(
        frame_type: ZclFrameType,
        manufacturer_specific: bool,
        direction: ClusterDirection,
        disable_default_response: bool,
    ) -> u8 {
        let mut fc = u8::from(frame_type);
        if manufacturer_specific {
            fc |= Self::FC_MANUFACTURER_SPECIFIC;
        }
        if matches!(direction, ClusterDirection::ServerToClient) {
            fc |= Self::FC_DIRECTION;
        }
        if disable_default_response {
            fc |= Self::FC_DISABLE_DEFAULT_RESPONSE;
        }
        fc
    }

    /// Whether a Default Response carrying `status` must be sent for this
    /// received command (ZCL r8 §2.5.12.2 / §2.4.1.1.4).
    ///
    /// The disable-default-response bit only suppresses *successful* Default
    /// Responses: an error status is always reported. A Default Response is
    /// never sent in reply to a Default Response.
    #[inline]
    #[must_use = "the header is only queried"]
    pub const fn default_response_required(&self, status: ZclStatus) -> bool {
        let is_default_rsp = self.frame_type() == ZclFrameType::Global
            && self.command_id.0 == u8::from(foundation::GeneralCommand::DefaultResponse);
        !is_default_rsp && (status != ZclStatus::Success || !self.disable_default_response())
    }

    /// Command direction.
    #[inline]
    #[must_use = "the header is only queried"]
    pub const fn direction(&self) -> ClusterDirection {
        if self.frame_control & Self::FC_DIRECTION != 0 {
            ClusterDirection::ServerToClient
        } else {
            ClusterDirection::ClientToServer
        }
    }

    /// Whether the default response is disabled.
    #[inline]
    #[must_use = "the header is only queried"]
    pub const fn disable_default_response(&self) -> bool { self.frame_control & Self::FC_DISABLE_DEFAULT_RESPONSE != 0 }

    /// Frame type (global vs. cluster-specific).
    ///
    /// Frames with a reserved frame type are rejected by [`Frame::parse`];
    /// for a hand-built header carrying reserved bits this returns
    /// `ClusterSpecific` so the frame is never treated as a foundation
    /// command. Use [`try_frame_type`](Self::try_frame_type) to detect them.
    #[inline]
    #[must_use = "the header is only queried"]
    pub const fn frame_type(&self) -> ZclFrameType { self.try_frame_type().unwrap_or(ZclFrameType::ClusterSpecific) }

    /// Whether the manufacturer code field is present.
    #[inline]
    #[must_use = "the header is only queried"]
    pub const fn is_manufacturer_specific(&self) -> bool { self.frame_control & Self::FC_MANUFACTURER_SPECIFIC != 0 }

    /// Status for a manufacturer-specific frame the receiver does not
    /// implement (ZCL r8 §2.5.12.4): `UNSUP_MANUF_GENERAL_COMMAND` for global
    /// frames, `UNSUP_MANUF_CLUSTER_COMMAND` for cluster-specific ones.
    /// Returns `None` for standard (non-manufacturer-specific) frames.
    ///
    /// Dispatchers without manufacturer extensions must answer such frames
    /// with this status instead of processing them as standard commands.
    #[inline]
    #[must_use = "the header is only queried"]
    pub const fn manufacturer_specific_unsupported_status(&self) -> Option<ZclStatus> {
        if !self.is_manufacturer_specific() {
            return None;
        }
        Some(match self.frame_type() {
            ZclFrameType::Global => ZclStatus::UnsupManufacturerGeneralCommand,
            ZclFrameType::ClusterSpecific => ZclStatus::UnsupManufacturerClusterCommand,
        })
    }

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(command_id: CommandId, frame_control: u8, manufacturer_code: Option<u16>, seq_number: u8) -> Self {
        Self { command_id, frame_control, manufacturer_code, seq_number }
    }

    /// Frame type, or `None` for the reserved values 0b10/0b11.
    #[inline]
    #[must_use = "the header is only queried"]
    pub const fn try_frame_type(&self) -> Option<ZclFrameType> {
        ZclFrameType::from_u8(self.frame_control & Self::FC_FRAME_TYPE_MASK)
    }
}

/// A parsed ZCL frame.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Frame {
    /// The frame header.
    pub header:  ZclFrameHeader,
    /// Payload bytes (excluding the header).
    pub payload: heapless::Vec<u8, MAX_ZCL_PAYLOAD>,
}

/// Errors that may occur during ZCL frame parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ZclFrameError {
    /// Invalid frame type bits.
    InvalidFrameType,
    /// Payload exceeds maximum buffer size.
    PayloadTooLarge,
    /// Buffer too short to contain a valid ZCL header.
    TooShort,
}

impl Frame {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(header: ZclFrameHeader, payload: heapless::Vec<u8, MAX_ZCL_PAYLOAD>) -> Self {
        Self { header, payload }
    }

    /// Convenience constructor for a cluster-specific frame.
    #[inline]
    #[must_use = "the frame is only built"]
    pub const fn new_cluster_specific(
        seq: u8,
        command_id: CommandId,
        direction: ClusterDirection,
        disable_default_response: bool,
    ) -> Self {
        Self {
            header:  ZclFrameHeader {
                command_id,
                frame_control: ZclFrameHeader::build_frame_control(
                    ZclFrameType::ClusterSpecific,
                    false,
                    direction,
                    disable_default_response,
                ),
                manufacturer_code: None,
                seq_number: seq,
            },
            payload: heapless::Vec::new(),
        }
    }

    /// Convenience constructor for a global-command frame.
    #[inline]
    #[must_use = "the frame is only built"]
    pub const fn new_global(
        seq: u8,
        command_id: CommandId,
        direction: ClusterDirection,
        disable_default_response: bool,
    ) -> Self {
        Self {
            header:  ZclFrameHeader {
                command_id,
                frame_control: ZclFrameHeader::build_frame_control(
                    ZclFrameType::Global,
                    false,
                    direction,
                    disable_default_response,
                ),
                manufacturer_code: None,
                seq_number: seq,
            },
            payload: heapless::Vec::new(),
        }
    }

    /// Parse a ZCL frame from a raw byte slice.
    ///
    /// # Errors
    ///
    /// `TooShort` when `data` ends inside the header, `InvalidFrameType` for
    /// a reserved frame type, `PayloadTooLarge` when the payload exceeds
    /// [`MAX_ZCL_PAYLOAD`].
    #[inline]
    pub fn parse(data: &[u8]) -> Result<Self, ZclFrameError> {
        // Frame control, sequence number and command identifier at least.
        let Some((&frame_control, after_control)) = data.split_first() else {
            return Err(ZclFrameError::TooShort);
        };
        if after_control.len() < 2 {
            return Err(ZclFrameError::TooShort);
        }
        if ZclFrameType::from_u8(frame_control).is_none() {
            return Err(ZclFrameError::InvalidFrameType);
        }
        let (manufacturer_code, after_code) = if frame_control & ZclFrameHeader::FC_MANUFACTURER_SPECIFIC == 0 {
            (None, after_control)
        } else {
            let (code, after_code) = after_control.split_first_chunk::<2>().ok_or(ZclFrameError::TooShort)?;
            (Some(u16::from_le_bytes(*code)), after_code)
        };
        let (&[seq_number, command_id], payload_bytes) =
            after_code.split_first_chunk::<2>().ok_or(ZclFrameError::TooShort)?;
        let payload = heapless::Vec::from_slice(payload_bytes).or(Err(ZclFrameError::PayloadTooLarge))?;
        Ok(Self {
            header: ZclFrameHeader { command_id: CommandId(command_id), frame_control, manufacturer_code, seq_number },
            payload,
        })
    }

    /// Serialize this frame into `buf`, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// `TooShort` when `buf` cannot hold the frame; nothing is written then.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> Result<usize, ZclFrameError> {
        let header = &self.header;
        let [code_low, code_high] = header.manufacturer_code.unwrap_or_default().to_le_bytes();
        let manufacturer_specific = [header.frame_control, code_low, code_high, header.seq_number, header.command_id.0];
        let standard = [header.frame_control, header.seq_number, header.command_id.0];
        let header_bytes: &[u8] = if header.manufacturer_code.is_some() { &manufacturer_specific } else { &standard };
        let total = header_bytes.len().saturating_add(self.payload.len());
        let (out_header, out_payload) = buf
            .get_mut(..total)
            .and_then(|out| out.split_at_mut_checked(header_bytes.len()))
            .ok_or(ZclFrameError::TooShort)?;
        out_header.copy_from_slice(header_bytes);
        out_payload.copy_from_slice(&self.payload);
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Default Response rules, evaluated at compile time: a successful
    /// command honours the disable bit, an error is always answered and a
    /// Default Response never is.
    const _: () = {
        let quiet = ZclFrameHeader::new(
            CommandId(0x00),
            ZclFrameHeader::build_frame_control(
                ZclFrameType::ClusterSpecific,
                false,
                ClusterDirection::ClientToServer,
                true,
            ),
            None,
            1,
        );
        assert!(!quiet.default_response_required(ZclStatus::Success), "the disable bit is ignored");
        assert!(quiet.default_response_required(ZclStatus::Failure), "an error goes unanswered");
        let default_rsp = ZclFrameHeader::new(
            CommandId(u8::from(foundation::GeneralCommand::DefaultResponse)),
            ZclFrameHeader::build_frame_control(ZclFrameType::Global, true, ClusterDirection::ServerToClient, false),
            Some(0x1234),
            2,
        );
        assert!(!default_rsp.default_response_required(ZclStatus::Failure), "a Default Response is answered");
        assert!(
            matches!(
                default_rsp.manufacturer_specific_unsupported_status(),
                Some(ZclStatus::UnsupManufacturerGeneralCommand)
            ),
            "a manufacturer-specific global frame is refused differently"
        );
    };

    #[test]
    fn reserved_frame_types_are_rejected() {
        for fc in [0x02_u8, 0x03, 0x12, 0x1B] {
            assert_eq!(Frame::parse(&[fc, 1, 0x00]).err(), Some(ZclFrameError::InvalidFrameType));
        }
        let frame = assert_ok!(Frame::parse(&[0x00, 1, 0x00]));
        assert_eq!(frame.header.try_frame_type(), Some(ZclFrameType::Global));
        let hand_built = ZclFrameHeader {
            command_id:        CommandId(0),
            frame_control:     0x02,
            manufacturer_code: None,
            seq_number:        0,
        };
        assert_eq!(hand_built.try_frame_type(), None);
        assert_eq!(hand_built.frame_type(), ZclFrameType::ClusterSpecific);
    }

    #[test]
    fn manufacturer_specific_frames_report_unsupported_status() {
        let global = assert_ok!(Frame::parse(&[0x04, 0x34, 0x12, 1, 0x00]));
        assert_eq!(global.header.manufacturer_code, Some(0x1234));
        assert_eq!(
            global.header.manufacturer_specific_unsupported_status(),
            Some(ZclStatus::UnsupManufacturerGeneralCommand)
        );
        let cluster = assert_ok!(Frame::parse(&[0x05, 0x34, 0x12, 1, 0x00]));
        assert_eq!(
            cluster.header.manufacturer_specific_unsupported_status(),
            Some(ZclStatus::UnsupManufacturerClusterCommand)
        );
        let standard = assert_ok!(Frame::parse(&[0x01, 1, 0x00]));
        assert_eq!(standard.header.manufacturer_specific_unsupported_status(), None);
    }

    #[test]
    fn disable_default_response_only_suppresses_success() {
        let ddr = assert_ok!(Frame::parse(&[0x11, 1, 0x00])).header;
        assert!(!ddr.default_response_required(ZclStatus::Success));
        assert!(ddr.default_response_required(ZclStatus::UnsupClusterCommand));
        let plain = assert_ok!(Frame::parse(&[0x01, 1, 0x00])).header;
        assert!(plain.default_response_required(ZclStatus::Success));
        // Never answer a Default Response with a Default Response.
        let dr = assert_ok!(Frame::parse(&[0x00, 1, 0x0B, 0x00, 0x81])).header;
        assert!(!dr.default_response_required(ZclStatus::Failure));
    }
}
