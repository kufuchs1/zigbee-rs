//! GPD Application Description command (GPDF `0xE4`) codec.
//!
//! A multi-sensor or Compact Attribute Reporting GPD announces "application
//! description follows" in its Commissioning command and then describes its
//! reports in one or more Application Description commands:
//!
//! ```text
//! u8 total number of reports, u8 number of reports in this frame,
//! report descriptor × number of reports
//!
//! report descriptor:
//!   u8 report ID, u8 options (bit 0 timeout period present),
//!   [u16 timeout period], u8 remaining length (of the data points),
//!   data point descriptor × n
//!
//! data point descriptor:
//!   u8 options (bits 0-2 attribute records - 1, bit 3 server cluster,
//!               bit 4 manufacturer ID present),
//!   u16 cluster ID, [u16 manufacturer ID], attribute record × (n + 1)
//!
//! attribute record:
//!   u16 attribute ID, u8 attribute data type,
//!   u8 options (bits 0-3 remaining length, bit 4 reported,
//!               bit 5 attribute value present),
//!   [u8 offset within the report, if reported], [value, if present]
//! ```
//!
//! The same report descriptors follow the Application Information of a GP
//! Pairing Configuration with action 0b101 (`gecko_sdk`
//! `emberAfFillCommandGreenPowerClusterGpPairingConfigurationSmart`).
//! [`ApplicationDescription::decode`] validates every descriptor, so the
//! iterators never meet malformed data; a descriptor is at least
//! [`MIN_REPORT_LEN`] octets (`gecko_sdk`
//! `GREEN_POWER_SERVER_MIN_REPORT_LENGTH`).

use crate::{Error, Result, codec::Reader};
use core::iter::from_fn;

/// Shortest report descriptor: report ID, options, remaining length and one
/// data point with one attribute record without offset or value.
pub const MIN_REPORT_LEN: usize = 10;

/// Report descriptor option: timeout period present.
const TIMEOUT_PRESENT: u8 = 0x01;
/// Data point option: attribute records − 1.
const RECORDS_MASK: u8 = 0x07;
/// Data point option: server cluster.
const SERVER_CLUSTER: u8 = 0x08;
/// Data point option: manufacturer ID present.
const MANUFACTURER_PRESENT: u8 = 0x10;
/// Attribute option: remaining length.
const REMAINING_MASK: u8 = 0x0F;
/// Attribute option: reported (offset within the report present).
const REPORTED: u8 = 0x10;
/// Attribute option: attribute value present.
const VALUE_PRESENT: u8 = 0x20;

/// A validated Application Description command payload (after the command
/// ID) or the report part of a GP Pairing Configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApplicationDescription<'desc> {
    /// Report descriptors in this frame.
    pub report_count:  u8,
    /// The report descriptors, back to back.
    pub reports:       &'desc [u8],
    /// Reports the GPD describes in total.
    pub total_reports: u8,
}

impl<'desc> ApplicationDescription<'desc> {
    /// Decode and validate an Application Description command payload.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field or descriptor is cut short,
    /// [`Error::TrailingBytes`] when bytes follow the last descriptor and
    /// [`Error::Unsupported`] for an invalid count or descriptor.
    #[inline]
    pub fn decode(payload: &'desc [u8]) -> Result<Self> {
        let mut reader = Reader::new(payload);
        let total_reports = reader.u8()?;
        let report_count = reader.u8()?;
        Self::from_parts(total_reports, report_count, reader.rest())
    }

    /// Validate `report_count` descriptors that fill `reports` exactly
    /// (GP Pairing Configuration application description).
    ///
    /// # Errors
    ///
    /// As [`decode`](Self::decode).
    #[inline]
    pub fn from_parts(total_reports: u8, report_count: u8, reports: &'desc [u8]) -> Result<Self> {
        if report_count == 0 || total_reports < report_count {
            return Err(Error::Unsupported);
        }
        let mut rest = reports;
        for _ in 0..report_count {
            rest = report(rest)?.1;
        }
        if !rest.is_empty() {
            return Err(Error::TrailingBytes);
        }
        Ok(Self { report_count, reports, total_reports })
    }

    /// The report descriptors.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = ReportDescriptor<'desc>> + 'desc { walk(self.reports, report) }
}

/// Decodes the item at the start of a buffer, returning it and the bytes
/// after it.
type Parse<'desc, T> = fn(&'desc [u8]) -> Result<(T, &'desc [u8])>;

/// One report descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReportDescriptor<'desc> {
    /// The data point descriptors.
    pub data_points: &'desc [u8],
    /// The whole descriptor as received.
    pub raw:         &'desc [u8],
    /// Report identifier (`0..total_reports`).
    pub report_id:   u8,
    /// Timeout period, when present.
    pub timeout:     Option<u16>,
}

impl<'desc> ReportDescriptor<'desc> {
    /// The data point descriptors.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = DataPoint<'desc>> + 'desc { walk(self.data_points, data_point) }
}

/// One data point descriptor (a cluster of the report).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DataPoint<'desc> {
    /// Cluster identifier.
    pub cluster_id:      u16,
    /// Manufacturer code, when present.
    pub manufacturer_id: Option<u16>,
    /// The attribute records.
    pub records:         &'desc [u8],
    /// Server (`true`) or client cluster.
    pub server:          bool,
}

impl<'desc> DataPoint<'desc> {
    /// The attribute records.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = AttributeRecord<'desc>> + 'desc { walk(self.records, attribute) }
}

/// One attribute record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttributeRecord<'desc> {
    /// Attribute identifier.
    pub attribute_id: u16,
    /// ZCL data type.
    pub data_type:    u8,
    /// Offset of the value within the Compact Attribute Report payload
    /// (after the report ID), when the attribute is reported.
    pub offset:       Option<u8>,
    /// Fixed attribute value, when present.
    pub value:        Option<&'desc [u8]>,
}

/// Decode the attribute record at the start of `buf`, returning it and the
/// bytes after it.
const fn attribute(buf: &[u8]) -> Result<(AttributeRecord<'_>, &[u8])> {
    let mut reader = Reader::new(buf);
    let attribute_id = reader.u16()?;
    let data_type = reader.u8()?;
    let options = reader.u8()?;
    let mut tail = Reader::new(reader.bytes(usize::from(options & REMAINING_MASK))?);
    let offset = if options & REPORTED != 0 { Some(tail.u8()?) } else { None };
    let value = tail.rest();
    if (options & VALUE_PRESENT != 0) == value.is_empty() {
        return Err(Error::Unsupported);
    }
    let record = AttributeRecord { attribute_id, data_type, offset, value: (!value.is_empty()).then_some(value) };
    Ok((record, reader.rest()))
}

/// Decode the data point descriptor at the start of `buf` and validate its
/// attribute records, returning it and the bytes after it.
fn data_point(buf: &[u8]) -> Result<(DataPoint<'_>, &[u8])> {
    let mut reader = Reader::new(buf);
    let options = reader.u8()?;
    let cluster_id = reader.u16()?;
    let manufacturer_id = if options & MANUFACTURER_PRESENT != 0 { Some(reader.u16()?) } else { None };
    let records_and_rest = reader.rest();
    let mut rest = records_and_rest;
    for _ in 0..=(options & RECORDS_MASK) {
        rest = attribute(rest)?.1;
    }
    let records = split(records_and_rest, records_and_rest.len().saturating_sub(rest.len()))?.0;
    let point = DataPoint { cluster_id, manufacturer_id, records, server: options & SERVER_CLUSTER != 0 };
    Ok((point, rest))
}

/// Decode the report descriptor at the start of `buf` and validate its data
/// points, returning it and the bytes after it.
fn report(buf: &[u8]) -> Result<(ReportDescriptor<'_>, &[u8])> {
    let mut reader = Reader::new(buf);
    let report_id = reader.u8()?;
    let options = reader.u8()?;
    let timeout = if options & TIMEOUT_PRESENT != 0 { Some(reader.u16()?) } else { None };
    let len = usize::from(reader.u8()?);
    let data_points = reader.bytes(len)?;
    let (raw, rest) = split(buf, buf.len().saturating_sub(reader.remaining()))?;
    if raw.len() < MIN_REPORT_LEN {
        return Err(Error::Unsupported);
    }
    let mut points = data_points;
    while !points.is_empty() {
        points = data_point(points)?.1;
    }
    let descriptor = ReportDescriptor { data_points, raw, report_id, timeout };
    Ok((descriptor, rest))
}

/// Split `buf` after its first `len` octets.
const fn split(buf: &[u8], len: usize) -> Result<(&[u8], &[u8])> { buf.split_at_checked(len).ok_or(Error::Truncated) }

/// The items `parse` decodes from `buf` one after the other, until one does
/// not decode.
fn walk<'desc, T>(buf: &'desc [u8], parse: Parse<'desc, T>) -> impl Iterator<Item = T> + 'desc
where
    T: 'desc,
{
    let mut rest = buf;
    from_fn(move || {
        let (item, tail) = parse(rest).ok()?;
        rest = tail;
        Some(item)
    })
}

#[cfg(test)]
#[path = "app_description/tests.rs"]
pub(crate) mod tests;
