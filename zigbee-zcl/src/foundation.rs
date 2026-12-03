//! ZCL foundation (global) commands — the command set shared by all clusters.

pub mod default_response;
pub mod discover;
pub mod read_attributes;
pub mod reporting;
pub mod write_attributes;

use crate::data_types::ZclValue;

/// Foundation command identifiers (ZCL Rev 8, Table 2-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-tests names `foundation::FoundationCommandId`; the rename belongs to the integration step"
)]
pub enum FoundationCommandId {
    ReadAttributes      = 0x00,
    ReadAttributesResponse = 0x01,
    WriteAttributes     = 0x02,
    WriteAttributesUndivided = 0x03,
    WriteAttributesResponse = 0x04,
    WriteAttributesNoResponse = 0x05,
    ConfigureReporting  = 0x06,
    ConfigureReportingResponse = 0x07,
    ReadReportingConfig = 0x08,
    ReadReportingConfigResponse = 0x09,
    ReportAttributes    = 0x0A,
    DefaultResponse     = 0x0B,
    DiscoverAttributes  = 0x0C,
    DiscoverAttributesResponse = 0x0D,
    DiscoverCommandsReceived = 0x11,
    DiscoverCommandsReceivedResponse = 0x12,
    DiscoverCommandsGenerated = 0x13,
    DiscoverCommandsGeneratedResponse = 0x14,
    DiscoverAttributesExtended = 0x15,
    DiscoverAttributesExtendedResponse = 0x16,
}

impl FoundationCommandId {
    /// Try to map a raw byte to a foundation command.
    #[inline]
    #[must_use = "the command identifier is only decoded"]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x00 => Some(Self::ReadAttributes),
            0x01 => Some(Self::ReadAttributesResponse),
            0x02 => Some(Self::WriteAttributes),
            0x03 => Some(Self::WriteAttributesUndivided),
            0x04 => Some(Self::WriteAttributesResponse),
            0x05 => Some(Self::WriteAttributesNoResponse),
            0x06 => Some(Self::ConfigureReporting),
            0x07 => Some(Self::ConfigureReportingResponse),
            0x08 => Some(Self::ReadReportingConfig),
            0x09 => Some(Self::ReadReportingConfigResponse),
            0x0A => Some(Self::ReportAttributes),
            0x0B => Some(Self::DefaultResponse),
            0x0C => Some(Self::DiscoverAttributes),
            0x0D => Some(Self::DiscoverAttributesResponse),
            0x11 => Some(Self::DiscoverCommandsReceived),
            0x12 => Some(Self::DiscoverCommandsReceivedResponse),
            0x13 => Some(Self::DiscoverCommandsGenerated),
            0x14 => Some(Self::DiscoverCommandsGeneratedResponse),
            0x15 => Some(Self::DiscoverAttributesExtended),
            0x16 => Some(Self::DiscoverAttributesExtendedResponse),
            _ => None,
        }
    }
}

const impl From<FoundationCommandId> for u8 {
    /// The command identifier on the wire (ZCL r8 Table 2-3).
    #[inline]
    fn from(command: FoundationCommandId) -> Self {
        match command {
            FoundationCommandId::ReadAttributes => 0x00,
            FoundationCommandId::ReadAttributesResponse => 0x01,
            FoundationCommandId::WriteAttributes => 0x02,
            FoundationCommandId::WriteAttributesUndivided => 0x03,
            FoundationCommandId::WriteAttributesResponse => 0x04,
            FoundationCommandId::WriteAttributesNoResponse => 0x05,
            FoundationCommandId::ConfigureReporting => 0x06,
            FoundationCommandId::ConfigureReportingResponse => 0x07,
            FoundationCommandId::ReadReportingConfig => 0x08,
            FoundationCommandId::ReadReportingConfigResponse => 0x09,
            FoundationCommandId::ReportAttributes => 0x0A,
            FoundationCommandId::DefaultResponse => 0x0B,
            FoundationCommandId::DiscoverAttributes => 0x0C,
            FoundationCommandId::DiscoverAttributesResponse => 0x0D,
            FoundationCommandId::DiscoverCommandsReceived => 0x11,
            FoundationCommandId::DiscoverCommandsReceivedResponse => 0x12,
            FoundationCommandId::DiscoverCommandsGenerated => 0x13,
            FoundationCommandId::DiscoverCommandsGeneratedResponse => 0x14,
            FoundationCommandId::DiscoverAttributesExtended => 0x15,
            FoundationCommandId::DiscoverAttributesExtendedResponse => 0x16,
        }
    }
}

/// Fills a payload buffer front to back; each piece goes in whole or not at
/// all, so a payload cut short by the buffer still ends on a record boundary.
pub(crate) struct PayloadWriter<'buf> {
    /// The payload buffer.
    buf: &'buf mut [u8],
    /// The number of bytes written so far.
    len: usize,
}

impl<'buf> PayloadWriter<'buf> {
    /// Whether `len` more bytes fit.
    pub(crate) const fn fits(&self, len: usize) -> bool { self.buf.len().saturating_sub(self.len) >= len }

    /// The number of bytes written so far.
    pub(crate) const fn len(&self) -> usize { self.len }

    /// A writer at the start of `buf`.
    pub(crate) const fn new(buf: &'buf mut [u8]) -> Self { Self { buf, len: 0 } }

    /// Append `bytes`; `None`, writing nothing, when they do not fit.
    pub(crate) fn put(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.len.checked_add(bytes.len())?;
        self.buf.get_mut(self.len..end)?.copy_from_slice(bytes);
        self.len = end;
        Some(())
    }

    /// Append `header` followed by `value` in its wire format; `None`, leaving
    /// the length unchanged, when they do not fit.
    pub(crate) fn put_value(&mut self, header: &[u8], value: &ZclValue) -> Option<()> {
        let (head, tail) = self.buf.get_mut(self.len..)?.split_at_mut_checked(header.len())?;
        let value_len = value.try_serialize(tail)?;
        head.copy_from_slice(header);
        self.len = self.len.checked_add(header.len())?.checked_add(value_len)?;
        Some(())
    }
}
