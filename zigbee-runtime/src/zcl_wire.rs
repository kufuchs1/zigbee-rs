//! Bounded ZCL wire helpers owned by the runtime dispatcher.
//!
//! The runtime queues every local ZCL response into a fixed
//! [`crate::PENDING_ZCL_DATA_CAP`]-byte slot. Two properties therefore matter
//! more here than in a general-purpose serializer:
//!
//! * a response must be made of *whole* records — a frame truncated in the
//!   middle of a record is malformed on the wire; and
//! * building it must never index past a buffer, whatever the record count or
//!   string lengths the cluster produced.
//!
//! The serializers below size each record exactly before writing it and stop
//! at the first record that would not fit, so the queued frame is always
//! well-formed and the write is always in bounds. ZCL r8 §2.5.2.3 (Read
//! Attributes Response) lets a server return the records that fit; the client
//! reads the remainder with a follow-up request.
//!
//! [`parse_configure_reporting_record`] is the single Configure Reporting
//! record parser. The dispatcher runs it over the whole payload *before*
//! changing any state so a malformed tail can no longer leave a partially
//! applied command behind.

use zigbee_zcl::{
    AttributeId,
    ZclStatus,
    data_types::{self, ZclDataType, ZclValue},
    foundation::{
        read_attributes::{ReadAttributeRecord, ReadAttributesResponse},
        reporting::{
            AttributeReport,
            ReadReportingConfigResponse,
            ReadReportingConfigResponseRecord,
            ReportDirection,
            ReportingConfig,
        },
    },
};

/// A write position in a bounded response buffer.
struct Writer<'buf> {
    /// The response buffer.
    buf: &'buf mut [u8],
    /// The number of bytes written so far.
    pos: usize,
}

impl<'buf> Writer<'buf> {
    /// A writer at the start of `buf`.
    const fn new(buf: &'buf mut [u8]) -> Self { Self { buf, pos: 0 } }

    /// Append `bytes` when they fit.
    fn put(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.pos.checked_add(bytes.len())?;
        self.buf.get_mut(self.pos..end)?.copy_from_slice(bytes);
        self.pos = end;
        Some(())
    }

    /// Append the serialized `value` when it fits.
    fn put_value(&mut self, value: &ZclValue) -> Option<()> {
        self.pos = put_value(self.buf, self.pos, value)?;
        Some(())
    }

    /// The bytes still free.
    const fn remaining(&self) -> usize { self.buf.len().saturating_sub(self.pos) }
}

/// The unread tail of a payload.
struct Reader<'payload> {
    /// The bytes not read yet.
    rest: &'payload [u8],
}

impl Reader<'_> {
    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (bytes, rest) = self.rest.split_first_chunk::<N>()?;
        self.rest = rest;
        Some(*bytes)
    }

    /// Skip `len` bytes.
    fn skip(&mut self, len: usize) -> Option<()> {
        self.rest = self.rest.get(len..)?;
        Some(())
    }

    /// The next little-endian `u16`.
    fn u16(&mut self) -> Option<u16> { self.array().map(u16::from_le_bytes) }

    /// The next byte.
    fn u8(&mut self) -> Option<u8> {
        let (&byte, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(byte)
    }
}

/// Exact ZCL wire length of `value` (as written by [`ZclValue::serialize`]).
#[inline]
pub const fn zcl_value_wire_len(value: &ZclValue) -> usize { value.wire_len() }

/// Write `value` into `buf[pos..]` only when it fits; returns the new position.
fn put_value(buf: &mut [u8], pos: usize, value: &ZclValue) -> Option<usize> {
    let len = zcl_value_wire_len(value);
    let end = pos.checked_add(len)?;
    let written = value.serialize(buf.get_mut(pos..end)?);
    debug_assert_eq!(written, len, "the wire length is exact");
    Some(end)
}

/// The value a Read Attributes record carries: only a successful read has one.
fn read_record_value(record: &ReadAttributeRecord) -> Option<&ZclValue> {
    if record.status == ZclStatus::Success { record.value.as_ref() } else { None }
}

/// Write one Read Attributes Response record.
fn put_read_attribute_record(writer: &mut Writer<'_>, record: &ReadAttributeRecord) -> Option<()> {
    writer.put(&record.id.0.to_le_bytes())?;
    writer.put(&[u8::from(record.status)])?;
    if let Some(value) = read_record_value(record) {
        writer.put(&[u8::from(record.data_type)])?;
        writer.put_value(value)?;
    }
    Some(())
}

/// Serialize a Read Attributes Response, keeping only whole records that fit.
///
/// Returns `(bytes_written, records_written)`.
pub fn serialize_read_attributes_response(response: &ReadAttributesResponse, buf: &mut [u8]) -> (usize, usize) {
    let mut writer = Writer::new(buf);
    let mut written = 0_usize;
    for record in &response.records {
        let needed = read_record_value(record).map_or(0, |value| zcl_value_wire_len(value).saturating_add(1));
        if needed.saturating_add(3) > writer.remaining() {
            break;
        }
        let start = writer.pos;
        if put_read_attribute_record(&mut writer, record).is_none() {
            writer.pos = start;
            break;
        }
        written = written.saturating_add(1);
    }
    (writer.pos, written)
}

/// The Send configuration and the Receive timeout a Read Reporting
/// Configuration record carries: only a successful record has the one of its
/// direction.
const fn reporting_record_parts(record: &ReadReportingConfigResponseRecord) -> (Option<&ReportingConfig>, Option<u16>) {
    if !matches!(record.status, ZclStatus::Success) {
        return (None, None);
    }
    match record.direction {
        ReportDirection::Send => (record.config.as_ref(), None),
        ReportDirection::Receive => (None, record.timeout),
    }
}

/// Write one Read Reporting Configuration Response record.
fn put_reporting_record(writer: &mut Writer<'_>, record: &ReadReportingConfigResponseRecord) -> Option<()> {
    let (send_config, timeout) = reporting_record_parts(record);
    writer.put(&[u8::from(record.status), u8::from(record.direction)])?;
    writer.put(&record.attribute_id.0.to_le_bytes())?;
    if let Some(config) = send_config {
        writer.put(&[u8::from(config.data_type)])?;
        writer.put(&config.min_interval.to_le_bytes())?;
        writer.put(&config.max_interval.to_le_bytes())?;
        if let Some(change) = config.reportable_change.as_ref() {
            writer.put_value(change)?;
        }
    }
    if let Some(timeout_s) = timeout {
        writer.put(&timeout_s.to_le_bytes())?;
    }
    Some(())
}

/// Serialize a Read Reporting Configuration Response, keeping only whole
/// records that fit. Returns `(bytes_written, records_written)`.
pub fn serialize_read_reporting_response(response: &ReadReportingConfigResponse, buf: &mut [u8]) -> (usize, usize) {
    let mut writer = Writer::new(buf);
    let mut written = 0_usize;
    for record in &response.records {
        let (send_config, timeout) = reporting_record_parts(record);
        let config_len = send_config
            .map_or(0, |config| config.reportable_change.as_ref().map_or(0, zcl_value_wire_len).saturating_add(5));
        let needed = config_len.saturating_add(timeout.map_or(0, |_| 2)).saturating_add(4);
        if needed > writer.remaining() {
            break;
        }
        let start = writer.pos;
        if put_reporting_record(&mut writer, record).is_none() {
            writer.pos = start;
            break;
        }
        written = written.saturating_add(1);
    }
    (writer.pos, written)
}

/// Parse one Configure Reporting attribute record starting at `*cursor`.
///
/// Returns `None` for any malformed record (unknown direction, truncated
/// fields, unknown data type, truncated reportable change). On success the
/// cursor is advanced past the record. Disabled (compiled-out) analog data
/// types are still *framed* correctly — their fixed-size reportable change
/// is skipped — so the record is reported as `INVALID_DATA_TYPE` by the
/// caller rather than turning the whole command into a malformed one.
pub fn parse_configure_reporting_record(payload: &[u8], cursor: &mut usize) -> Option<ReportingConfig> {
    let mut reader = Reader { rest: payload.get(*cursor..)? };
    let direction = match reader.u8()? {
        0x00 => ReportDirection::Send,
        0x01 => ReportDirection::Receive,
        _ => return None,
    };
    let attribute_id = AttributeId(reader.u16()?);
    let config = match direction {
        ReportDirection::Send => {
            let data_type = ZclDataType::from_u8(reader.u8()?)?;
            let min_interval = reader.u16()?;
            let max_interval = reader.u16()?;
            let reportable_change = if !data_types::is_analog_type(data_type) {
                None
            } else if data_types::is_data_type_enabled(data_type) {
                let (value, consumed) = ZclValue::deserialize(data_type, reader.rest)?;
                reader.skip(consumed)?;
                Some(value)
            } else {
                reader.skip(data_types::data_type_size(data_type)?)?;
                None
            };
            ReportingConfig { attribute_id, data_type, direction, max_interval, min_interval, reportable_change }
        },
        ReportDirection::Receive => ReportingConfig {
            attribute_id,
            data_type: ZclDataType::NoData,
            direction,
            max_interval: reader.u16()?,
            min_interval: 0,
            reportable_change: None,
        },
    };
    *cursor = payload.len().saturating_sub(reader.rest.len());
    Some(config)
}

/// Validate a whole Configure Reporting payload without changing any state.
///
/// Returns the number of records when every record is well formed, `None`
/// for an empty or malformed payload.
pub fn count_configure_reporting_records(payload: &[u8]) -> Option<usize> {
    if payload.is_empty() {
        return None;
    }
    let mut cursor = 0_usize;
    let mut records = 0_usize;
    while cursor < payload.len() {
        parse_configure_reporting_record(payload, &mut cursor)?;
        records = records.checked_add(1)?;
    }
    Some(records)
}

/// Write one Report Attributes record into `buf[pos..]`; returns the new
/// position, `None` (with nothing committed) if it does not fit.
fn put_report_record(buf: &mut [u8], pos: usize, record: &AttributeReport) -> Option<usize> {
    let header_end = pos.checked_add(3)?;
    let header = buf.get_mut(pos..header_end)?;
    let (id, data_type) = header.split_first_chunk_mut::<2>()?;
    *id = record.id.0.to_le_bytes();
    data_type.copy_from_slice(&[u8::from(record.data_type)]);
    put_value(buf, header_end, &record.value)
}

/// Pack whole Report Attributes records, starting at `records[start]`, into
/// `buf`.
///
/// Returns `(bytes_written, next_record)`. Records are never split: packing
/// stops before the first record that does not fit. When `records[start]`
/// alone cannot fit an empty `buf` it is unsendable in a single frame; the
/// result is then `(0, start + 1)` so the caller can skip it explicitly.
pub fn pack_report_records(records: &[AttributeReport], start: usize, buf: &mut [u8]) -> (usize, usize) {
    let mut pos = 0_usize;
    let mut next = start;
    while let Some(record) = records.get(next) {
        let fits = pos
            .checked_add(3)
            .and_then(|header_end| header_end.checked_add(zcl_value_wire_len(&record.value)))
            .filter(|&record_end| record_end <= buf.len());
        let Some(record_end) = fits else {
            if pos == 0 {
                return (0, next.saturating_add(1));
            }
            break;
        };
        // `record_end` already bounds the whole record, so this cannot fail;
        // the header bytes written are not committed unless it succeeds.
        let Some(written_end) = put_report_record(buf, pos, record) else {
            break;
        };
        debug_assert_eq!(written_end, record_end, "the record ends where it was sized to end");
        pos = written_end;
        next = next.saturating_add(1);
    }
    (pos, next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use heapless::Vec;

    /// A character string of `len` letters.
    fn string(len: usize) -> ZclValue {
        let mut letters = Vec::new();
        for &letter in b"abcdefghijklmnopqrstuvwxyz".iter().cycle().take(len) {
            assert_eq!(letters.push(letter), Ok(()), "the string fits");
        }
        ZclValue::CharString(letters)
    }

    /// A character-string report of attribute `id`.
    const fn report(id: u16, value: ZclValue) -> AttributeReport {
        AttributeReport { data_type: ZclDataType::CharString, id: AttributeId(id), value }
    }

    #[test]
    fn report_packing_keeps_whole_records_and_skips_unsendable_ones() {
        // 3 + 11 = 14 bytes, 3 + 31 = 34 bytes (never fits 30), 14 bytes.
        let records = [report(1, string(10)), report(2, string(30)), report(3, string(10)), report(4, string(10))];
        let mut buf = [0_u8; 30];
        assert_eq!(pack_report_records(&records, 0, &mut buf), (14, 1));
        assert_eq!(buf.get(..4), Some(&[0x01, 0x00, u8::from(ZclDataType::CharString), 10][..]));
        // The oversized record is reported as unsendable, not truncated.
        assert_eq!(pack_report_records(&records, 1, &mut buf), (0, 2));
        assert_eq!(pack_report_records(&records, 2, &mut buf), (28, 4));
        assert_eq!(pack_report_records(&records, 4, &mut buf), (0, 4));
    }

    #[test]
    fn value_wire_len_matches_serializer_for_every_variant() {
        let values = [
            ZclValue::NoData,
            ZclValue::Bool(true),
            ZclValue::Bitmap8(1),
            ZclValue::Bitmap16(1),
            ZclValue::Bitmap32(1),
            ZclValue::Bitmap64(1),
            ZclValue::U8(1),
            ZclValue::U16(1),
            ZclValue::U24(1),
            ZclValue::U32(1),
            ZclValue::U48(1),
            ZclValue::U64(1),
            ZclValue::I8(1),
            ZclValue::I16(1),
            ZclValue::I32(1),
            ZclValue::I64(1),
            ZclValue::Enum8(1),
            ZclValue::Enum16(1),
            ZclValue::Float32(1.0),
            ZclValue::Float64(1.0),
            ZclValue::OctetString(Vec::new()),
            string(data_types::MAX_STRING_LEN),
            ZclValue::UtcTime(1),
            ZclValue::IeeeAddr(1),
            ZclValue::SecurityKey128([7; 16]),
        ];
        for value in values {
            let mut buf = [0_u8; 64];
            assert_eq!(value.serialize(&mut buf), zcl_value_wire_len(&value));
        }
    }

    #[test]
    fn read_attributes_response_keeps_only_whole_records_and_never_panics() {
        let mut response = ReadAttributesResponse { records: Vec::new() };
        while response.records.len() < response.records.capacity() {
            let id = assert_ok!(u16::try_from(response.records.len()));
            let pushed = response.records.push(ReadAttributeRecord {
                data_type: ZclDataType::CharString,
                id:        AttributeId(id),
                status:    ZclStatus::Success,
                value:     Some(string(data_types::MAX_STRING_LEN)),
            });
            assert!(pushed.is_ok(), "the record fits");
        }
        // Each record is 2 + 1 + 1 + 33 = 37 bytes.
        for cap in [0_usize, 3, 36, 37, 73, 74, 125, 253] {
            let mut buf = [0xEE_u8; 253];
            let (len, records) = serialize_read_attributes_response(&response, assert_some!(buf.get_mut(..cap)));
            let expected = cap.div_euclid(37).min(response.records.len());
            assert_eq!(records, expected, "cap {cap}");
            assert_eq!(len, expected.saturating_mul(37), "cap {cap}");
            assert!(assert_some!(buf.get(cap..)).iter().all(|&byte| byte == 0xEE), "cap {cap}");
        }
    }

    #[test]
    fn read_attributes_response_mixes_error_and_value_records() {
        let mut response = ReadAttributesResponse { records: Vec::new() };
        let unsupported = response.records.push(ReadAttributeRecord {
            data_type: ZclDataType::NoData,
            id:        AttributeId(0x0001),
            status:    ZclStatus::UnsupportedAttribute,
            value:     None,
        });
        assert!(unsupported.is_ok(), "the error record fits");
        let read = response.records.push(ReadAttributeRecord {
            data_type: ZclDataType::U16,
            id:        AttributeId(0x0002),
            status:    ZclStatus::Success,
            value:     Some(ZclValue::U16(0x1234)),
        });
        assert!(read.is_ok(), "the value record fits");
        let mut buf = [0_u8; 16];
        let (len, records) = serialize_read_attributes_response(&response, &mut buf);
        assert_eq!(records, 2);
        assert_eq!(buf.get(..len), Some(&[0x01, 0x00, 0x86, 0x02, 0x00, 0x00, 0x21, 0x34, 0x12][..]));
    }

    #[test]
    fn configure_record_parser_rejects_every_truncation() {
        // Send, attr 0x0000, int16, min 1, max 10, change 0x0005.
        let record = [0x00, 0x00, 0x00, 0x29, 0x01, 0x00, 0x0A, 0x00, 0x05, 0x00];
        assert_eq!(count_configure_reporting_records(&record), Some(1));
        for len in 0..record.len() {
            assert_eq!(count_configure_reporting_records(assert_some!(record.get(..len))), None);
        }
        let two_records = [record, record];
        let two = two_records.as_flattened();
        assert_eq!(count_configure_reporting_records(two), Some(2));
        for len in 11..20 {
            assert_eq!(count_configure_reporting_records(assert_some!(two.get(..len))), None);
        }
        // Bad direction / unknown type.
        assert_eq!(count_configure_reporting_records(&[0x02, 0, 0]), None);
        assert_eq!(count_configure_reporting_records(&[0x00, 0, 0, 0xFE, 0, 0, 0, 0]), None);
        // Receive record: dir + attr + timeout.
        assert_eq!(count_configure_reporting_records(&[0x01, 0x00, 0x00, 0x10, 0x00]), Some(1));
    }
}
