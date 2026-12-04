//! Write Attributes command (0x02) and Write Attributes Response (0x03).

use crate::{
    AttributeId,
    ZclStatus,
    attribute::AttributeStore,
    clusters::AttributeStoreMutAccess,
    data_types::{ZclDataType, ZclValue, data_type_size},
    foundation::PayloadWriter,
};

/// Maximum number of attributes in a single write request / response.
pub const MAX_WRITE_ATTRS: usize = 16;

/// A single write record: attribute to write, its data type, and the value.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct WriteAttributeRecord {
    /// The data type the record declares.
    pub data_type: ZclDataType,
    /// The attribute to write.
    pub id:        AttributeId,
    /// The value to write.
    pub value:     ZclValue,
}

impl WriteAttributeRecord {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(data_type: ZclDataType, id: AttributeId, value: ZclValue) -> Self { Self { data_type, id, value } }
}

/// Write Attributes request.
#[derive(Debug, Clone)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `write_attributes::WriteAttributesRequest`; the rename belongs to \
              a follow-up change"
)]
#[non_exhaustive]
pub struct WriteAttributesRequest {
    /// The write records, in request order.
    pub records: heapless::Vec<WriteAttributeRecord, MAX_WRITE_ATTRS>,
}

/// A single status record in the Write Attributes Response.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct WriteAttributeStatusRecord {
    /// The attribute written.
    pub id:     AttributeId,
    /// The outcome of the write.
    pub status: ZclStatus,
}

impl WriteAttributeStatusRecord {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(id: AttributeId, status: ZclStatus) -> Self { Self { id, status } }
}

/// Write Attributes Response.
#[derive(Debug, Clone)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `write_attributes::WriteAttributesResponse`; the rename belongs to \
              a follow-up change"
)]
#[non_exhaustive]
pub struct WriteAttributesResponse {
    /// One status record per write record, in request order.
    pub records: heapless::Vec<WriteAttributeStatusRecord, MAX_WRITE_ATTRS>,
}

/// A per-attribute Write failure discovered while parsing (a disabled /
/// unsupported data type), tagged with the record's zero-based position in the
/// request.
///
/// The ordinal lets [`WriteAttributesParseOutcome::merge_in_request_order`]
/// splice these failures back among the applied records' statuses in exact wire
/// order, even when attribute IDs repeat — ordering never depends on matching
/// IDs.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct WriteAttributeParseFailure {
    /// Zero-based index of this record within the original request.
    pub ordinal: u8,
    /// Status to report for this record.
    pub record:  WriteAttributeStatusRecord,
}

/// Decoded records plus attribute-specific failures that do not invalidate
/// other writes in the same command.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`WriteAttributesRequest::parse_checked` returns it); the rename belongs to \
              a follow-up change"
)]
pub struct WriteAttributesParseOutcome {
    /// Per-record failures found while parsing (disabled/unsupported data
    /// type → `INVALID_DATA_TYPE`, string over capacity → `INVALID_VALUE`),
    /// each carrying its original request ordinal so the response can be
    /// reassembled in wire order.
    pub invalid_data_types: heapless::Vec<WriteAttributeParseFailure, MAX_WRITE_ATTRS>,
    /// The records that decoded to a storable value.
    pub request:            WriteAttributesRequest,
}

impl WriteAttributesParseOutcome {
    /// Merge the statuses produced for the *supported* records (`applied`, in
    /// the order of [`Self::request`]'s records) with the disabled-data-type
    /// failures captured during parsing, restoring the exact order of the
    /// original request.
    ///
    /// The merge is purely positional: every failure carries the ordinal of the
    /// record it replaced, and the applied statuses fill the remaining ordinals
    /// in order. Duplicate attribute IDs therefore stay unambiguous.
    ///
    /// `applied` is expected to hold exactly one status per supported record
    /// (as produced by [`process_write_dyn`] /
    /// [`validate_write_undivided_dyn`]).
    #[inline(never)]
    #[must_use = "the merged response is only built"]
    pub fn merge_in_request_order(&self, applied: &WriteAttributesResponse) -> WriteAttributesResponse {
        let mut records = heapless::Vec::new();
        let mut failures = self.invalid_data_types.iter().peekable();
        let mut statuses = applied.records.iter().copied();
        loop {
            // Records are emitted in request order, so the next ordinal is
            // the number of records emitted so far.
            let next = match failures.peek() {
                Some(failure) if failure.ordinal.widen::<usize>() == records.len() => None,
                _ => statuses.next(),
            };
            let Some(record) = next.or_else(|| failures.next().map(|failure| failure.record)) else {
                break;
            };
            if records.push(record).is_err() {
                break;
            }
        }
        WriteAttributesResponse { records }
    }
}

/// Reason a Write Attributes payload could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `write_attributes::WriteAttributesParseError`; the rename belongs to a \
              follow-up change"
)]
#[non_exhaustive]
pub enum WriteAttributesParseError {
    /// The payload is empty, ends inside a record or holds more than
    /// [`MAX_WRITE_ATTRS`] records.
    Malformed,
}

impl WriteAttributesRequest {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(records: heapless::Vec<WriteAttributeRecord, MAX_WRITE_ATTRS>) -> Self { Self { records } }

    /// Parse from ZCL payload bytes.
    #[inline]
    #[must_use = "the request is only parsed"]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let outcome = Self::parse_checked(data).ok()?;
        outcome.invalid_data_types.is_empty().then_some(outcome.request)
    }

    /// Parse while preserving disabled data types for per-attribute ZCL errors.
    ///
    /// # Errors
    ///
    /// `Malformed` for an empty payload, a payload ending inside a record, an
    /// unknown or variable-length data type that cannot be skipped, and more
    /// than [`MAX_WRITE_ATTRS`] records.
    #[inline]
    pub fn parse_checked(data: &[u8]) -> Result<WriteAttributesParseOutcome, WriteAttributesParseError> {
        // A ZCL Write Attributes command must carry at least one write record.
        // An empty payload is malformed; accepting it would serialize a
        // vacuous "all writes succeeded" response for a request that wrote
        // nothing.
        if data.is_empty() {
            return Err(WriteAttributesParseError::Malformed);
        }
        let mut records = heapless::Vec::new();
        let mut invalid_data_types = heapless::Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            let (&id_bytes, after_id) = rest.split_first_chunk::<2>().ok_or(WriteAttributesParseError::Malformed)?;
            let (&tag, value_bytes) = after_id.split_first().ok_or(WriteAttributesParseError::Malformed)?;
            // Every record decoded so far went to one of the two lists.
            let ordinal = records.len().saturating_add(invalid_data_types.len());
            if ordinal == MAX_WRITE_ATTRS {
                return Err(WriteAttributesParseError::Malformed);
            }
            let id = AttributeId(u16::from_le_bytes(id_bytes));
            let data_type = ZclDataType::from_u8(tag).ok_or(WriteAttributesParseError::Malformed)?;
            if let Some((value, consumed)) = ZclValue::deserialize(data_type, value_bytes) {
                rest = value_bytes.get(consumed..).ok_or(WriteAttributesParseError::Malformed)?;
                records
                    .push(WriteAttributeRecord { data_type, id, value })
                    .or(Err(WriteAttributesParseError::Malformed))?;
                continue;
            }
            // The value cannot be stored (disabled type, or a string longer
            // than the inline capacity): if it is still well-delimited, skip
            // it and fail only this record.
            let (skip, status) = if matches!(data_type, ZclDataType::OctetString | ZclDataType::CharString) {
                // 0xFF denotes an invalid string with no payload.
                let &len = value_bytes.first().ok_or(WriteAttributesParseError::Malformed)?;
                let payload = if len == 0xFF { 0 } else { len.widen::<usize>() };
                (payload.saturating_add(1), ZclStatus::InvalidValue)
            } else {
                // Fixed-size value of a disabled type. Long (16-bit) strings
                // have no fixed size and remain malformed.
                (data_type_size(data_type).ok_or(WriteAttributesParseError::Malformed)?, ZclStatus::InvalidDataType)
            };
            rest = value_bytes.get(skip..).ok_or(WriteAttributesParseError::Malformed)?;
            let failure = WriteAttributeParseFailure {
                // Below `MAX_WRITE_ATTRS` (16).
                ordinal: ordinal.truncate(),
                record:  WriteAttributeStatusRecord { id, status },
            };
            invalid_data_types.push(failure).or(Err(WriteAttributesParseError::Malformed))?;
        }
        Ok(WriteAttributesParseOutcome { invalid_data_types, request: Self { records } })
    }

    /// Serialize to ZCL payload bytes. Returns bytes written.
    ///
    /// Only complete records are written. Never panics.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut out = PayloadWriter::new(buf);
        for record in &self.records {
            let [low, high] = record.id.0.to_le_bytes();
            if out.put_value(&[low, high, u8::from(record.data_type)], &record.value).is_none() {
                break;
            }
        }
        out.len()
    }
}

impl WriteAttributesResponse {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(records: heapless::Vec<WriteAttributeStatusRecord, MAX_WRITE_ATTRS>) -> Self { Self { records } }

    /// Serialize the response to ZCL payload bytes.
    ///
    /// Per the spec, if all writes succeed a single Success status with no
    /// attribute ID is returned.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut out = PayloadWriter::new(buf);
        if self.records.iter().all(|record| record.status == ZclStatus::Success) {
            return usize::from(out.put(&[u8::from(ZclStatus::Success)]).is_some());
        }
        for record in self.records.iter().filter(|record| record.status != ZclStatus::Success) {
            let [low, high] = record.id.0.to_le_bytes();
            if out.put(&[u8::from(record.status), low, high]).is_none() {
                break;
            }
        }
        out.len()
    }
}

/// The status of a write that returned `result`.
fn write_status(result: Result<(), ZclStatus>) -> ZclStatus { result.err().unwrap_or(ZclStatus::Success) }

/// Process a Write Attributes request against an attribute store.
#[inline]
pub fn process_write<const N: usize>(
    store: &mut AttributeStore<N>,
    request: &WriteAttributesRequest,
) -> WriteAttributesResponse {
    // A response holds as many records as a request.
    let records = request
        .records
        .iter()
        .map(|record| WriteAttributeStatusRecord {
            id:     record.id,
            status: write_status(store.set(record.id, record.value.clone())),
        })
        .collect();
    WriteAttributesResponse { records }
}

/// Process a Write Attributes Undivided request (command 0x03).
///
/// All attributes are validated first; if any single write would fail,
/// none are applied ("all or nothing" semantics).
#[inline]
pub fn process_write_undivided<const N: usize>(
    store: &mut AttributeStore<N>,
    request: &WriteAttributesRequest,
) -> WriteAttributesResponse {
    // First pass: validate all writes through the same resolver `set` uses so
    // validation covers *every* way the apply below could fail (unsupported /
    // read-only / value-type mismatch), keeping the second pass
    // partial-commit-free. A response holds as many records as a request.
    let records: heapless::Vec<_, MAX_WRITE_ATTRS> = request
        .records
        .iter()
        .map(|record| WriteAttributeStatusRecord {
            id:     record.id,
            status: write_status(store.validate_set(record.id, &record.value)),
        })
        .collect();

    // Second pass: apply if all valid. Every record already passed
    // `validate_set`, so none of these `set` calls can fail, and the
    // response is the single all-success status.
    if records.iter().all(|record| record.status == ZclStatus::Success) {
        for record in &request.records {
            let applied = store.set(record.id, record.value.clone());
            debug_assert!(applied.is_ok(), "a validated write is applied");
        }
    }
    WriteAttributesResponse { records }
}

/// Process a Write Attributes request using a type-erased attribute store.
///
/// This is the shared "apply every record and collect its status" engine for
/// all three type-erased write paths. `#[inline(never)]` keeps the
/// `ZclValue`-clone + `store.set` loop compiled exactly once instead of being
/// duplicated inside each foundation write closure (0x02 / 0x03 commit / 0x05).
#[inline(never)]
pub fn process_write_dyn(
    store: &mut dyn AttributeStoreMutAccess,
    request: &WriteAttributesRequest,
) -> WriteAttributesResponse {
    // A response holds as many records as a request.
    let records = request
        .records
        .iter()
        .map(|record| WriteAttributeStatusRecord {
            id:     record.id,
            status: write_status(store.set(record.id, record.value.clone())),
        })
        .collect();
    WriteAttributesResponse { records }
}

/// Process a Write Attributes No Response request (command 0x05) using
/// type-erased store.
///
/// Applies every record through the shared [`process_write_dyn`] engine and
/// discards the collected status, since command 0x05 must not emit a response.
#[inline]
pub fn process_write_no_response_dyn(store: &mut dyn AttributeStoreMutAccess, request: &WriteAttributesRequest) {
    process_write_dyn(store, request);
}

/// Process a Write Attributes Undivided request (command 0x03) using
/// type-erased store.
///
/// All-or-nothing: validates every write first; if any would fail, none are
/// applied.
#[inline]
pub fn process_write_undivided_dyn(
    store: &mut dyn AttributeStoreMutAccess,
    request: &WriteAttributesRequest,
) -> WriteAttributesResponse {
    let validation = validate_write_undivided_dyn(store, request);
    if validation.records.iter().any(|record| record.status != ZclStatus::Success) {
        return validation;
    }

    // All records validated, so the command can be applied atomically through
    // the same shared apply engine as the regular write path.
    process_write_dyn(store, request)
}

/// Validate an undivided write without applying any record.
///
/// Preflights each record with
/// [`validate_set`](AttributeStoreMutAccess::validate_set), which returns the
/// exact status the matching [`set`](AttributeStoreMutAccess::set) would
/// produce. A caller that only applies the batch when every status is
/// [`ZclStatus::Success`] is therefore guaranteed the apply phase cannot fail
/// part-way.
#[inline]
#[must_use = "the validation statuses are only computed"]
pub fn validate_write_undivided_dyn(
    store: &dyn AttributeStoreMutAccess,
    request: &WriteAttributesRequest,
) -> WriteAttributesResponse {
    // A response holds as many records as a request.
    let records = request
        .records
        .iter()
        .map(|record| WriteAttributeStatusRecord {
            id:     record.id,
            status: write_status(store.validate_set(record.id, &record.value)),
        })
        .collect();
    WriteAttributesResponse { records }
}

#[cfg(test)]
mod tests {
    use super::{
        WriteAttributeRecord,
        WriteAttributesParseError,
        WriteAttributesRequest,
        process_write_dyn,
        process_write_no_response_dyn,
        process_write_undivided_dyn,
        validate_write_undivided_dyn,
    };
    use crate::{
        AttributeId,
        ZclStatus,
        attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
        data_types::{ZclDataType, ZclValue},
    };

    /// A U8 write to 0x0001, a Float32 write to 0x1234 and a U16 write to
    /// 0x0002.
    const MIXED_FLOAT32_PAYLOAD: [u8; 16] = [
        0x01,
        0x00,
        u8::from(ZclDataType::U8),
        0x2A,
        0x34,
        0x12,
        u8::from(ZclDataType::Float32),
        0,
        0,
        0,
        0,
        0x02,
        0x00,
        u8::from(ZclDataType::U16),
        0x78,
        0x56,
    ];

    /// The wire code of `status`.
    const fn code(status: ZclStatus) -> u8 { u8::from(status) }

    /// Store fixture with a writable `0x0001` (U8) and a writable `0x0002`
    /// (U16).
    fn writable_store() -> AttributeStore<2> {
        let mut store = AttributeStore::new();
        let first = AttributeDefinition::new(AttributeId(0x0001), ZclDataType::U8, AttributeAccess::ReadWrite, "first");
        assert_eq!(store.register(first, ZclValue::U8(0)), Ok(()));
        let second =
            AttributeDefinition::new(AttributeId(0x0002), ZclDataType::U16, AttributeAccess::ReadWrite, "second");
        assert_eq!(store.register(second, ZclValue::U16(0)), Ok(()));
        store
    }

    /// Store fixture with a writable `0x0001` (U8) and a **read-only** `0x0003`
    /// (U8), used to exercise interleaved processed failures next to a
    /// parse-time disabled-type failure.
    fn store_with_readonly() -> AttributeStore<4> {
        let mut store = AttributeStore::new();
        let writable =
            AttributeDefinition::new(AttributeId(0x0001), ZclDataType::U8, AttributeAccess::ReadWrite, "writable");
        assert_eq!(store.register(writable, ZclValue::U8(0)), Ok(()));
        let read_only =
            AttributeDefinition::new(AttributeId(0x0003), ZclDataType::U8, AttributeAccess::ReadOnly, "read-only");
        assert_eq!(store.register(read_only, ZclValue::U8(0x55)), Ok(()));
        store
    }

    /// Wire-order regression: a request that interleaves an *unsupported*
    /// record, a *disabled-data-type* record, a *read-only* record and a
    /// *duplicate unsupported* record must serialize its failure statuses in
    /// exact request order. Before the ordinal-preserving merge, the disabled
    /// type (parsed aside) was appended last, so it surfaced out of order.
    #[test]
    fn interleaved_failures_serialize_in_request_order() {
        // ord0: 0x0009 unsupported | ord1: 0x1234 Float32 (disabled)
        // ord2: 0x0003 read-only   | ord3: 0x0009 unsupported (duplicate id)
        let payload = [
            0x09,
            0x00,
            u8::from(ZclDataType::U8),
            0x11,
            0x34,
            0x12,
            u8::from(ZclDataType::Float32),
            0,
            0,
            0,
            0,
            0x03,
            0x00,
            u8::from(ZclDataType::U8),
            0x22,
            0x09,
            0x00,
            u8::from(ZclDataType::U8),
            0x33,
        ];

        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&payload));
        // Three supported records decoded; the disabled Float32 kept at ord1.
        assert_eq!(outcome.request.records.len(), 3);
        assert_eq!(outcome.invalid_data_types.len(), 1);
        assert_eq!(outcome.invalid_data_types.first().map(|failure| failure.ordinal), Some(1));

        let mut store = store_with_readonly();
        let applied = process_write_dyn(&mut store, &outcome.request);
        let response = outcome.merge_in_request_order(&applied);

        let mut payload_out = [0_u8; 16];
        let len = response.serialize(&mut payload_out);
        assert_eq!(
            payload_out.get(..len),
            Some(
                &[
                    code(ZclStatus::UnsupportedAttribute),
                    0x09,
                    0x00,
                    // The disabled type (ord1) lands *between* the processed
                    // failures, not appended after them.
                    code(ZclStatus::InvalidDataType),
                    0x34,
                    0x12,
                    code(ZclStatus::ReadOnly),
                    0x03,
                    0x00,
                    code(ZclStatus::UnsupportedAttribute),
                    0x09,
                    0x00,
                ][..]
            )
        );
    }

    /// Undivided atomicity (finding 2): the second record's *declared*
    /// `data_type` matches the attribute (U16), but the carried `ZclValue` is
    /// U8 — the exact case old prevalidation (comparing only
    /// `record.data_type`) admitted, letting `set` fail after the first record
    /// had already committed. `validate_set` now predicts the `set` failure, so
    /// nothing applies.
    #[test]
    fn undivided_declared_type_ok_but_value_type_mismatch_applies_nothing() {
        let request = WriteAttributesRequest {
            records: assert_ok!(heapless::Vec::from_slice(&[
                WriteAttributeRecord {
                    data_type: ZclDataType::U8,
                    id:        AttributeId(0x0001),
                    value:     ZclValue::U8(0x2A),
                },
                WriteAttributeRecord {
                    data_type: ZclDataType::U16, // declared U16 (matches def) …
                    id:        AttributeId(0x0002),
                    value:     ZclValue::U8(0x99), // … but value is U8 → set fails
                },
            ])),
        };

        let mut store = writable_store();
        let response = process_write_undivided_dyn(&mut store, &request);

        // Atomic: neither the valid first record nor the mismatched second
        // wrote.
        assert_eq!(store.get(AttributeId(0x0001)), Some(&ZclValue::U8(0)));
        assert_eq!(store.get(AttributeId(0x0002)), Some(&ZclValue::U16(0)));
        let statuses: heapless::Vec<ZclStatus, 4> = response.records.iter().map(|record| record.status).collect();
        assert_eq!(statuses.as_slice(), &[ZclStatus::Success, ZclStatus::InvalidDataType]);
    }

    #[test]
    fn disabled_float32_is_reported_as_an_invalid_data_type() {
        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&MIXED_FLOAT32_PAYLOAD));
        let ids: heapless::Vec<AttributeId, 4> = outcome.request.records.iter().map(|record| record.id).collect();
        assert_eq!(ids.as_slice(), &[AttributeId(0x0001), AttributeId(0x0002)]);
        // The disabled Float32 record sits *between* the two supported records,
        // so its recorded ordinal must be 1 (not appended at the end).
        let [failure] = assert_some!(outcome.invalid_data_types.as_array::<1>()).each_ref();
        assert_eq!(failure.ordinal, 1);
        assert_eq!(failure.record.id, AttributeId(0x1234));
        assert_eq!(failure.record.status, ZclStatus::InvalidDataType);
    }

    #[test]
    fn regular_mixed_write_applies_valid_records_and_reports_disabled_float() {
        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&MIXED_FLOAT32_PAYLOAD));
        let mut store = writable_store();
        let applied = process_write_dyn(&mut store, &outcome.request);
        let response = outcome.merge_in_request_order(&applied);

        assert_eq!(store.get(AttributeId(0x0001)), Some(&ZclValue::U8(0x2A)));
        assert_eq!(store.get(AttributeId(0x0002)), Some(&ZclValue::U16(0x5678)));
        let mut payload = [0_u8; 8];
        let len = response.serialize(&mut payload);
        assert_eq!(payload.get(..len), Some(&[code(ZclStatus::InvalidDataType), 0x34, 0x12][..]));
    }

    #[test]
    fn undivided_mixed_write_validates_all_records_without_applying_any() {
        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&MIXED_FLOAT32_PAYLOAD));
        let store = writable_store();
        let validated = validate_write_undivided_dyn(&store, &outcome.request);
        let response = outcome.merge_in_request_order(&validated);

        assert_eq!(store.get(AttributeId(0x0001)), Some(&ZclValue::U8(0)));
        assert_eq!(store.get(AttributeId(0x0002)), Some(&ZclValue::U16(0)));
        let mut payload = [0_u8; 8];
        let len = response.serialize(&mut payload);
        assert_eq!(payload.get(..len), Some(&[code(ZclStatus::InvalidDataType), 0x34, 0x12][..]));
    }

    #[test]
    fn no_response_mixed_write_applies_valid_records() {
        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&MIXED_FLOAT32_PAYLOAD));
        let mut store = writable_store();
        process_write_no_response_dyn(&mut store, &outcome.request);

        assert_eq!(store.get(AttributeId(0x0001)), Some(&ZclValue::U8(0x2A)));
        assert_eq!(store.get(AttributeId(0x0002)), Some(&ZclValue::U16(0x5678)));
    }

    /// The refactor routes 0x02 (regular) and the 0x03 (undivided) commit phase
    /// through the same `process_write_dyn` engine, so an all-valid undivided
    /// write must apply every record and report all-success — byte-identical to
    /// the regular write for the same records.
    #[test]
    fn undivided_all_valid_write_applies_every_record() {
        let request = WriteAttributesRequest {
            records: assert_ok!(heapless::Vec::from_slice(&[
                WriteAttributeRecord {
                    data_type: ZclDataType::U8,
                    id:        AttributeId(0x0001),
                    value:     ZclValue::U8(0x2A),
                },
                WriteAttributeRecord {
                    data_type: ZclDataType::U16,
                    id:        AttributeId(0x0002),
                    value:     ZclValue::U16(0x5678),
                },
            ])),
        };

        let mut undivided_store = writable_store();
        let undivided = process_write_undivided_dyn(&mut undivided_store, &request);
        let mut regular_store = writable_store();
        let regular = process_write_dyn(&mut regular_store, &request);

        // Both engines apply the same writes and produce the same status
        // records.
        assert_eq!(undivided_store.get(AttributeId(0x0001)), Some(&ZclValue::U8(0x2A)));
        assert_eq!(undivided_store.get(AttributeId(0x0002)), Some(&ZclValue::U16(0x5678)));
        assert!(undivided.records.iter().all(|record| record.status == ZclStatus::Success));
        let mut undivided_payload = [0_u8; 8];
        let mut regular_payload = [0_u8; 8];
        let undivided_len = undivided.serialize(&mut undivided_payload);
        let regular_len = regular.serialize(&mut regular_payload);
        assert_eq!(undivided_payload.get(..undivided_len), regular_payload.get(..regular_len));
    }

    /// Undivided atomicity: if any record would fail,
    /// `process_write_undivided_dyn` must apply *nothing* and return the
    /// validation statuses (not the apply statuses). This guards the "all or
    /// nothing" contract preserved by the refactor.
    #[test]
    fn undivided_write_with_one_failing_record_applies_nothing() {
        let request = WriteAttributesRequest {
            records: assert_ok!(heapless::Vec::from_slice(&[
                WriteAttributeRecord {
                    data_type: ZclDataType::U8,
                    id:        AttributeId(0x0001),
                    value:     ZclValue::U8(0x2A),
                },
                // 0x0003 is not registered → UnsupportedAttribute during
                // validation.
                WriteAttributeRecord {
                    data_type: ZclDataType::U8,
                    id:        AttributeId(0x0003),
                    value:     ZclValue::U8(0x55),
                },
            ])),
        };

        let mut store = writable_store();
        let response = process_write_undivided_dyn(&mut store, &request);

        // No record applied — the valid first record must remain untouched.
        assert_eq!(store.get(AttributeId(0x0001)), Some(&ZclValue::U8(0)));
        // Response carries per-record validation statuses.
        let statuses: heapless::Vec<ZclStatus, 4> = response.records.iter().map(|record| record.status).collect();
        assert_eq!(statuses.as_slice(), &[ZclStatus::Success, ZclStatus::UnsupportedAttribute]);
    }

    #[test]
    fn no_response_write_applies_same_records_as_regular_write() {
        // The no-response path delegates to `process_write_dyn`; its observable
        // effect on the store must match the regular write for the same
        // request.
        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&MIXED_FLOAT32_PAYLOAD));
        let mut regular_store = writable_store();
        let regular = process_write_dyn(&mut regular_store, &outcome.request);
        assert_eq!(regular.records.len(), 2);
        let mut no_resp_store = writable_store();
        process_write_no_response_dyn(&mut no_resp_store, &outcome.request);

        assert_eq!(no_resp_store.get(AttributeId(0x0001)), regular_store.get(AttributeId(0x0001)));
        assert_eq!(no_resp_store.get(AttributeId(0x0002)), regular_store.get(AttributeId(0x0002)));
    }

    #[test]
    fn disabled_float64_is_reported_as_an_invalid_data_type() {
        let payload = [0x78, 0x56, u8::from(ZclDataType::Float64), 0, 0, 0, 0, 0, 0, 0, 0];

        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&payload));
        assert!(outcome.request.records.is_empty());
        let [failure] = assert_some!(outcome.invalid_data_types.as_array::<1>()).each_ref();
        assert_eq!(failure.ordinal, 0);
        assert_eq!(failure.record.id, AttributeId(0x5678));
    }

    #[test]
    fn trailing_partial_record_is_malformed() {
        let payload = [0x01, 0x00];
        assert_eq!(WriteAttributesRequest::parse_checked(&payload).err(), Some(WriteAttributesParseError::Malformed));
    }

    #[test]
    fn disabled_records_count_toward_max_write_attrs() {
        // Disabled data types still occupy a record slot, so they count toward
        // the MAX_WRITE_ATTRS cap: MAX_WRITE_ATTRS - 1 valid records plus one
        // disabled Float64 record fill the request exactly.
        let mut payload = heapless::Vec::<u8, 256>::new();
        for id in 0..super::MAX_WRITE_ATTRS.saturating_sub(1) {
            let [low, high] = assert_ok!(u16::try_from(id)).to_le_bytes();
            assert_ok!(payload.extend_from_slice(&[low, high, u8::from(ZclDataType::U8), low]));
        }
        // Disabled Float64 record: id(2) + type(1) + value(8).
        assert_ok!(payload.extend_from_slice(&[0xFF, 0x00, u8::from(ZclDataType::Float64)]));
        assert_ok!(payload.extend_from_slice(&[0_u8; 8]));

        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&payload));
        assert_eq!(outcome.request.records.len(), super::MAX_WRITE_ATTRS.saturating_sub(1));
        assert_eq!(outcome.invalid_data_types.len(), 1);

        // One more record (the 17th) overflows the cap regardless of its type.
        assert_ok!(payload.extend_from_slice(&[0xEE, 0x0E, u8::from(ZclDataType::U8), 0]));
        assert_eq!(WriteAttributesRequest::parse_checked(&payload).err(), Some(WriteAttributesParseError::Malformed));
    }
}

/// Record-count / empty-payload bounds are independent of which data-type
/// features are enabled, so they live in their own always-compiled module
/// (the module above only compiles when a float type is disabled).
#[cfg(test)]
mod bounds_tests {
    use super::{MAX_WRITE_ATTRS, WriteAttributeRecord, WriteAttributesParseError, WriteAttributesRequest};
    use crate::{
        AttributeId,
        ZclStatus,
        data_types::{ZclDataType, ZclValue},
    };

    #[test]
    fn empty_payload_is_malformed() {
        // A Write Attributes command with no records is malformed; it must not
        // decode to an empty request that serializes a vacuous Success.
        assert_eq!(WriteAttributesRequest::parse_checked(&[]).err(), Some(WriteAttributesParseError::Malformed));
        assert!(WriteAttributesRequest::parse(&[]).is_none());
    }

    #[test]
    fn max_write_attrs_records_accepted_seventeenth_rejected() {
        // Each record is id(2 LE) + type(U8) + value(1) = 4 bytes.
        let mut payload = heapless::Vec::<u8, 256>::new();
        for id in 0..MAX_WRITE_ATTRS {
            let [low, high] = assert_ok!(u16::try_from(id)).to_le_bytes();
            assert_ok!(payload.extend_from_slice(&[low, high, u8::from(ZclDataType::U8), low]));
        }

        // Exactly MAX_WRITE_ATTRS records decode successfully.
        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&payload));
        assert_eq!(outcome.request.records.len(), MAX_WRITE_ATTRS);
        assert!(outcome.invalid_data_types.is_empty());

        // A 17th record exceeds the cap and is rejected as Malformed.
        let [low, high] = assert_ok!(u16::try_from(MAX_WRITE_ATTRS)).to_le_bytes();
        assert_ok!(payload.extend_from_slice(&[low, high, u8::from(ZclDataType::U8), 0]));
        assert_eq!(WriteAttributesRequest::parse_checked(&payload).err(), Some(WriteAttributesParseError::Malformed));
    }

    #[test]
    fn oversized_or_unstorable_values_fail_only_their_own_record() {
        let mut payload: heapless::Vec<u8, 128> = heapless::Vec::new();
        // #0: CharString of 40 bytes (> inline capacity) → INVALID_VALUE
        assert_ok!(payload.extend_from_slice(&[0x05, 0x00, u8::from(ZclDataType::CharString), 40]));
        assert_ok!(payload.extend_from_slice(&[b'a'; 40]));
        // #1: valid U8
        assert_ok!(payload.extend_from_slice(&[0x06, 0x00, u8::from(ZclDataType::U8), 7]));
        // #2: another valid U8
        assert_ok!(payload.extend_from_slice(&[0x07, 0x00, u8::from(ZclDataType::U8), 9]));
        // #3: invalid (0xFF length) CharString → INVALID_VALUE
        assert_ok!(payload.extend_from_slice(&[0x08, 0x00, u8::from(ZclDataType::CharString), 0xFF]));
        let outcome = assert_ok!(WriteAttributesRequest::parse_checked(&payload));
        let ids: heapless::Vec<AttributeId, 4> = outcome.request.records.iter().map(|record| record.id).collect();
        assert_eq!(ids.as_slice(), &[AttributeId(6), AttributeId(7)]);
        let failures: heapless::Vec<(u8, u16, ZclStatus), 4> = outcome
            .invalid_data_types
            .iter()
            .map(|failure| (failure.ordinal, failure.record.id.0, failure.record.status))
            .collect();
        assert_eq!(failures.as_slice(), &[(0, 5, ZclStatus::InvalidValue), (3, 8, ZclStatus::InvalidValue)]);
        // A string length running past the payload is still malformed.
        assert_eq!(
            WriteAttributesRequest::parse_checked(&[0x05, 0x00, 0x42, 40, b'a']).err(),
            Some(WriteAttributesParseError::Malformed)
        );
    }

    #[test]
    fn request_serializer_writes_complete_records_only() {
        let string = ZclValue::CharString(assert_ok!(heapless::Vec::from_slice(&[b'w'; 32])));
        let mut records = heapless::Vec::new();
        for id in 0..2_u16 {
            assert_ok!(records.push(WriteAttributeRecord {
                data_type: ZclDataType::CharString,
                id:        AttributeId(id),
                value:     string.clone(),
            }));
        }
        let req = WriteAttributesRequest { records };
        for cap in 0..80 {
            let mut buf = [0_u8; 80];
            assert_eq!(req.serialize(assert_some!(buf.get_mut(..cap))), cap.div_euclid(36).min(2).saturating_mul(36));
        }
    }
}
