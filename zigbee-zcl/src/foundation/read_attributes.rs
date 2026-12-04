//! Read Attributes command (0x00) and Read Attributes Response (0x01).

use crate::{
    AttributeId,
    ZclStatus,
    clusters::AttributeStoreAccess,
    data_types::{ZclDataType, ZclValue},
    foundation::PayloadWriter,
};

/// Maximum number of attributes in a single read request / response.
pub const MAX_READ_ATTRS: usize = 16;

/// Read Attributes request — a list of attribute IDs to read.
#[derive(Debug, Clone)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `read_attributes::ReadAttributesRequest`; the rename belongs to a \
              follow-up change"
)]
#[non_exhaustive]
pub struct ReadAttributesRequest {
    /// The attributes to read, in request order.
    pub attributes: heapless::Vec<AttributeId, MAX_READ_ATTRS>,
}

/// A single record in the Read Attributes Response.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReadAttributeRecord {
    /// Present only when `status == Success`.
    pub data_type: ZclDataType,
    /// The attribute read.
    pub id:        AttributeId,
    /// The outcome of the read.
    pub status:    ZclStatus,
    /// The attribute's value, present only when `status == Success`.
    pub value:     Option<ZclValue>,
}

/// Read Attributes Response.
#[derive(Debug, Clone)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `read_attributes::ReadAttributesResponse`; the rename belongs to a follow-up \
              change"
)]
#[non_exhaustive]
pub struct ReadAttributesResponse {
    /// One record per attribute read, in request order.
    pub records: heapless::Vec<ReadAttributeRecord, MAX_READ_ATTRS>,
}

impl ReadAttributesRequest {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(attributes: heapless::Vec<AttributeId, MAX_READ_ATTRS>) -> Self { Self { attributes } }

    /// Parse from ZCL payload bytes (list of little-endian u16 attribute IDs).
    /// Requests with more than [`MAX_READ_ATTRS`] IDs are truncated.
    #[inline]
    #[must_use = "the request is only parsed"]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let (ids, remainder) = data.as_chunks::<2>();
        if !remainder.is_empty() {
            return None;
        }
        // Requests naming more attributes than we can track are answered for
        // the first MAX_READ_ATTRS IDs instead of being dropped entirely; the
        // response could not carry more records in one frame anyway.
        let attributes = ids.iter().take(MAX_READ_ATTRS).map(|&id| AttributeId(u16::from_le_bytes(id))).collect();
        Some(Self { attributes })
    }

    /// Serialize to ZCL payload bytes. Returns bytes written.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut out = PayloadWriter::new(buf);
        for attribute in &self.attributes {
            if out.put(&attribute.0.to_le_bytes()).is_none() {
                break;
            }
        }
        out.len()
    }
}

impl ReadAttributeRecord {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(data_type: ZclDataType, id: AttributeId, status: ZclStatus, value: Option<ZclValue>) -> Self {
        Self { data_type, id, status, value }
    }

    /// Append one complete record to `out`, or return `None` without a
    /// partial record when it does not fit.
    fn serialize_into(&self, out: &mut PayloadWriter<'_>) -> Option<()> {
        let [id_low, id_high] = self.id.0.to_le_bytes();
        if self.status != ZclStatus::Success {
            return out.put(&[id_low, id_high, u8::from(self.status)]);
        }
        let Some(value) = self.value.as_ref() else {
            // A successful record without a value cannot be encoded; report
            // it as a failure rather than emitting a header without a value.
            return out.put(&[id_low, id_high, u8::from(ZclStatus::Failure)]);
        };
        out.put_value(&[id_low, id_high, u8::from(self.status), u8::from(self.data_type)], value)
    }
}

impl ReadAttributesResponse {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(records: heapless::Vec<ReadAttributeRecord, MAX_READ_ATTRS>) -> Self { Self { records } }

    /// Parse from ZCL payload bytes.
    #[inline]
    #[must_use = "the response is only parsed"]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let mut records = heapless::Vec::new();
        let mut rest = data;
        // A record starts with its attribute ID and status; shorter trailing
        // bytes are ignored.
        while let Some((&id, after_id)) = rest.split_first_chunk::<2>()
            && let Some((&status_code, after_status)) = after_id.split_first()
        {
            let status = ZclStatus::from_u8(status_code);
            rest = after_status;
            let (data_type, value) = match rest.split_first() {
                Some((&tag, after_tag)) if status == ZclStatus::Success => {
                    let data_type = ZclDataType::from_u8(tag)?;
                    let (value, consumed) = ZclValue::deserialize(data_type, after_tag)?;
                    rest = after_tag.get(consumed..)?;
                    (data_type, Some(value))
                },
                _ => (ZclDataType::NoData, None),
            };
            records
                .push(ReadAttributeRecord { data_type, id: AttributeId(u16::from_le_bytes(id)), status, value })
                .ok()?;
        }
        Some(Self { records })
    }

    /// Serialize the response to ZCL payload bytes. Returns bytes written.
    ///
    /// Only complete records are emitted: once a record (header plus value)
    /// does not fit, serialization stops so the payload stays well-formed and
    /// carries as many records as fit (ZCL r8 §2.5.2.3). Never panics.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut out = PayloadWriter::new(buf);
        for record in &self.records {
            if record.serialize_into(&mut out).is_none() {
                break;
            }
        }
        out.len()
    }
}

/// Process a Read Attributes request using a type-erased attribute store.
#[inline]
pub fn process_read_dyn(store: &dyn AttributeStoreAccess, request: &ReadAttributesRequest) -> ReadAttributesResponse {
    // A response holds as many records as a request names attributes.
    let records = request
        .attributes
        .iter()
        .map(|&id| {
            let (status, data_type, value) = match store.find(id) {
                None => (ZclStatus::UnsupportedAttribute, ZclDataType::NoData, None),
                Some(definition) if !definition.access.is_readable() => {
                    (ZclStatus::WriteOnly, ZclDataType::NoData, None)
                },
                Some(definition) => store.get(id).map_or((ZclStatus::Failure, ZclDataType::NoData, None), |value| {
                    (ZclStatus::Success, definition.data_type, Some(value.clone()))
                }),
            };
            ReadAttributeRecord { data_type, id, status, value }
        })
        .collect();
    ReadAttributesResponse { records }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Four successful 32-byte string records followed by an unsupported
    /// attribute.
    fn long_string_response() -> ReadAttributesResponse {
        let string = ZclValue::CharString(heapless::Vec::from_slice(&[b'x'; 32]).unwrap_or_default());
        let mut records = heapless::Vec::new();
        for id in 0..4_u16 {
            let record = ReadAttributeRecord {
                data_type: ZclDataType::CharString,
                id:        AttributeId(id),
                status:    ZclStatus::Success,
                value:     Some(string.clone()),
            };
            assert_eq!(records.push(record).ok(), Some(()));
        }
        let unsupported = ReadAttributeRecord {
            data_type: ZclDataType::NoData,
            id:        AttributeId(9),
            status:    ZclStatus::UnsupportedAttribute,
            value:     None,
        };
        assert_eq!(records.push(unsupported).ok(), Some(()));
        ReadAttributesResponse { records }
    }

    #[test]
    fn response_serializer_never_panics_and_emits_only_complete_records() {
        let resp = long_string_response();
        let mut full = [0_u8; 256];
        let full_len = resp.serialize(&mut full);
        // 4 × (2 id + 1 status + 1 type + 1 len + 32) + 3 = 151
        assert_eq!(full_len, 151);
        for cap in 0..full.len() {
            let mut buf = [0xAA_u8; 256];
            let len = resp.serialize(assert_some!(buf.get_mut(..cap)));
            assert!(len <= cap);
            // Each emitted record is complete: the output parses and the
            // record count matches the number of 37-byte records that fit.
            let parsed = assert_some!(ReadAttributesResponse::parse(assert_some!(buf.get(..len))));
            let expected = cap.div_euclid(37).min(4).saturating_add(usize::from(cap >= 151));
            assert_eq!(parsed.records.len(), expected, "cap {cap}");
            assert_eq!(buf.get(..len), full.get(..len));
        }
    }

    #[test]
    fn success_record_without_value_is_encoded_as_failure() {
        let mut records = heapless::Vec::new();
        assert_ok!(records.push(ReadAttributeRecord {
            data_type: ZclDataType::U8,
            id:        AttributeId(1),
            status:    ZclStatus::Success,
            value:     None,
        }));
        let mut buf = [0_u8; 8];
        let len = ReadAttributesResponse { records }.serialize(&mut buf);
        assert_eq!(buf.get(..len), Some(&[0x01, 0x00, u8::from(ZclStatus::Failure)][..]));
    }

    #[test]
    fn request_with_more_than_max_ids_is_answered_for_the_first_max() {
        let mut payload = [0_u8; 2 * (MAX_READ_ATTRS + 4)];
        for (id, chunk) in (0_u16..).zip(payload.as_chunks_mut::<2>().0.iter_mut()) {
            *chunk = id.to_le_bytes();
        }
        let req = assert_some!(ReadAttributesRequest::parse(&payload));
        assert_eq!(req.attributes.len(), MAX_READ_ATTRS);
        assert_eq!(req.attributes.get(15), Some(&AttributeId(15)));
        assert!(ReadAttributesRequest::parse(assert_some!(payload.get(..3))).is_none());
    }
}
