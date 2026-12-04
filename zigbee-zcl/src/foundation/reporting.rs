//! ZCL attribute reporting — configuration, engine, and wire formats.

use crate::{
    AttributeId,
    ZclStatus,
    attribute::AttributeStore,
    clusters::AttributeStoreAccess,
    data_types::{ZclDataType, ZclValue, is_analog_type},
    foundation::PayloadWriter,
};

/// Default reporting capacity for general-purpose products.
pub const MAX_REPORT_CONFIGS: usize = 16;

/// Direction field in a reporting configuration record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ReportDirection {
    /// Send reports (direction = 0x00).
    Send    = 0x00,
    /// Receive reports (direction = 0x01).
    Receive = 0x01,
}

impl ReportDirection {
    /// The direction with the wire code `code`, `None` for a reserved one.
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::Send),
            0x01 => Some(Self::Receive),
            _ => None,
        }
    }
}

const impl From<ReportDirection> for u8 {
    /// The direction field on the wire (ZCL r8 §2.5.7.1.1).
    #[inline]
    fn from(direction: ReportDirection) -> Self {
        match direction {
            ReportDirection::Send => 0x00,
            ReportDirection::Receive => 0x01,
        }
    }
}

/// Reporting configuration for a single attribute.
#[derive(Debug, Clone)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `reporting::ReportingConfig`; the rename belongs to a follow-up \
              change"
)]
#[non_exhaustive]
pub struct ReportingConfig {
    /// The attribute reported.
    pub attribute_id:      AttributeId,
    /// The attribute's data type (`NoData` for a Receive configuration).
    pub data_type:         ZclDataType,
    /// Whether this device sends or receives the reports.
    pub direction:         ReportDirection,
    /// Maximum interval: 0 disables periodic reports; 0xFFFF disables automatic
    /// reports. The timeout period of a Receive configuration.
    pub max_interval:      u16,
    /// Minimum reporting interval in seconds.
    pub min_interval:      u16,
    /// Minimum change to trigger a report (for analog types).
    pub reportable_change: Option<ZclValue>,
}

/// Configure Reporting request (command 0x06).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConfigureReportingRequest {
    /// The configuration records, in request order.
    pub configs: heapless::Vec<ReportingConfig, MAX_REPORT_CONFIGS>,
}

/// A single status record in the Configure Reporting Response.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConfigureReportingStatusRecord {
    /// The attribute configured.
    pub attribute_id: AttributeId,
    /// The direction of the configuration.
    pub direction:    ReportDirection,
    /// The outcome of the configuration.
    pub status:       ZclStatus,
}

impl ConfigureReportingStatusRecord {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(attribute_id: AttributeId, direction: ReportDirection, status: ZclStatus) -> Self {
        Self { attribute_id, direction, status }
    }
}

/// Configure Reporting response (command 0x07).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConfigureReportingResponse {
    /// One status record per configuration record, in request order.
    pub records: heapless::Vec<ConfigureReportingStatusRecord, MAX_REPORT_CONFIGS>,
}

/// An attribute report record (used in Report Attributes command 0x0A).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AttributeReport {
    /// The attribute's data type.
    pub data_type: ZclDataType,
    /// The attribute reported.
    pub id:        AttributeId,
    /// The attribute's value.
    pub value:     ZclValue,
}

impl AttributeReport {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(data_type: ZclDataType, id: AttributeId, value: ZclValue) -> Self { Self { data_type, id, value } }
}

/// Report Attributes payload (command 0x0A).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReportAttributes {
    /// The reports, in payload order.
    pub reports: heapless::Vec<AttributeReport, MAX_REPORT_CONFIGS>,
}

/// Internal state for a single configured report.
#[derive(Debug, Clone)]
struct ReportState {
    /// The cluster of the reported attribute.
    cluster_id: u16,
    /// The reporting configuration.
    config:     ReportingConfig,
    /// Seconds elapsed since the last report was sent.
    elapsed:    u16,
    /// The endpoint of the reported attribute.
    endpoint:   u8,
    /// An explicit request made the report due on the next pass.
    forced:     bool,
    /// Last reported value (for change detection).
    last_value: Option<ZclValue>,
}

/// Engine that tracks configured reports and decides when to generate them.
#[derive(Debug)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `reporting::ReportingEngine`; the rename belongs to a follow-up \
              change"
)]
pub struct ReportingEngine {
    /// The configured reports, in configuration order.
    states: heapless::Vec<ReportState, MAX_REPORT_CONFIGS>,
}

/// Read Reporting Configuration request (command 0x08).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReadReportingConfigRequest {
    /// The configurations to read, in request order.
    pub records: heapless::Vec<ReadReportingConfigRecord, MAX_REPORT_CONFIGS>,
}

/// A single record in the Read Reporting Configuration request.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReadReportingConfigRecord {
    /// The attribute whose configuration is read.
    pub attribute_id: AttributeId,
    /// The direction of the configuration.
    pub direction:    ReportDirection,
}

/// Read Reporting Configuration Response (command 0x09).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReadReportingConfigResponse {
    /// One record per configuration read, in request order.
    pub records: heapless::Vec<ReadReportingConfigResponseRecord, MAX_REPORT_CONFIGS>,
}

/// A single record in the Read Reporting Configuration Response.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReadReportingConfigResponseRecord {
    /// The attribute whose configuration is read.
    pub attribute_id: AttributeId,
    /// Present only when status == Success and direction == Send.
    pub config:       Option<ReportingConfig>,
    /// The direction of the configuration.
    pub direction:    ReportDirection,
    /// The outcome of the read.
    pub status:       ZclStatus,
    /// Timeout period, present when status == Success and direction == Receive.
    pub timeout:      Option<u16>,
}

impl ConfigureReportingResponse {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(records: heapless::Vec<ConfigureReportingStatusRecord, MAX_REPORT_CONFIGS>) -> Self {
        Self { records }
    }

    /// Serialize to ZCL payload bytes.
    ///
    /// Per ZCL spec: if all statuses are Success, send a single record with
    /// status=Success only. Otherwise, send individual status records.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut out = PayloadWriter::new(buf);
        if self.records.iter().all(|record| record.status == ZclStatus::Success) {
            return usize::from(out.put(&[u8::from(ZclStatus::Success)]).is_some());
        }
        for record in &self.records {
            let [low, high] = record.attribute_id.0.to_le_bytes();
            if out.put(&[u8::from(record.status), u8::from(record.direction), low, high]).is_none() {
                break;
            }
        }
        out.len()
    }
}

impl ReportAttributes {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(reports: heapless::Vec<AttributeReport, MAX_REPORT_CONFIGS>) -> Self { Self { reports } }

    /// Number of leading reports that [`serialize`](Self::serialize) can fit
    /// in `capacity` bytes. Callers can use this to avoid marking reports
    /// as sent that were not transmitted.
    #[inline]
    #[must_use = "the reports are only measured"]
    pub fn records_fitting(&self, capacity: usize) -> usize {
        let mut used = 0_usize;
        self.reports
            .iter()
            .take_while(|report| {
                used = used.saturating_add(3).saturating_add(report.value.wire_len());
                used <= capacity
            })
            .count()
    }

    /// Serialize Report Attributes payload to ZCL wire format.
    ///
    /// Only complete records are written; serialization stops at the first
    /// record that does not fit. Never panics.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut out = PayloadWriter::new(buf);
        for report in &self.reports {
            let [low, high] = report.id.0.to_le_bytes();
            if out.put_value(&[low, high, u8::from(report.data_type)], &report.value).is_none() {
                break;
            }
        }
        out.len()
    }
}

impl ConfigureReportingRequest {
    /// Parse a non-empty sequence of complete reporting records.
    #[inline]
    #[must_use = "the request is only parsed"]
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.is_empty() {
            return None;
        }
        let mut configs = heapless::Vec::new();
        let mut rest = data;
        while !rest.is_empty() {
            let (config, consumed) = ReportingConfig::parse_record(rest)?;
            rest = rest.get(consumed..)?;
            configs.push(config).ok()?;
        }
        Some(Self { configs })
    }
}

impl ReportingConfig {
    /// Serialize this configuration as one Configure Reporting attribute
    /// record (the exact inverse of [`parse_record`](Self::parse_record)).
    ///
    /// Returns `None` without a usable result when `buf` is too short or an
    /// analog Send record has no representable reportable change.
    #[inline]
    pub fn encode_record(&self, buf: &mut [u8]) -> Option<usize> {
        let mut out = PayloadWriter::new(buf);
        let direction = u8::from(self.direction);
        let [id_low, id_high] = self.attribute_id.0.to_le_bytes();
        let [max_low, max_high] = self.max_interval.to_le_bytes();
        if self.direction == ReportDirection::Receive {
            out.put(&[direction, id_low, id_high, max_low, max_high])?;
            return Some(out.len());
        }
        let [min_low, min_high] = self.min_interval.to_le_bytes();
        let record = [direction, id_low, id_high, u8::from(self.data_type), min_low, min_high, max_low, max_high];
        if is_analog_type(self.data_type) {
            out.put_value(&record, self.reportable_change.as_ref()?)?;
        } else {
            out.put(&record)?;
        }
        Some(out.len())
    }

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        attribute_id: AttributeId,
        data_type: ZclDataType,
        direction: ReportDirection,
        max_interval: u16,
        min_interval: u16,
        reportable_change: Option<ZclValue>,
    ) -> Self {
        Self { attribute_id, data_type, direction, max_interval, min_interval, reportable_change }
    }

    /// Parse one Configure Reporting attribute record (ZCL wire format).
    ///
    /// Returns the configuration and the number of bytes consumed.
    #[inline]
    #[must_use = "the record is only parsed"]
    pub fn parse_record(data: &[u8]) -> Option<(Self, usize)> {
        let (&direction_code, after_direction) = data.split_first()?;
        let direction = ReportDirection::from_code(direction_code)?;
        let (&id_bytes, after_id) = after_direction.split_first_chunk::<2>()?;
        let attribute_id = AttributeId(u16::from_le_bytes(id_bytes));

        if direction == ReportDirection::Receive {
            // Receive direction: timeout period
            let (&timeout, _) = after_id.split_first_chunk::<2>()?;
            let config = Self {
                attribute_id,
                data_type: ZclDataType::NoData,
                direction,
                max_interval: u16::from_le_bytes(timeout),
                min_interval: 0,
                reportable_change: None,
            };
            return Some((config, 5));
        }
        let (&[tag, min_low, min_high, max_low, max_high], after_intervals) = after_id.split_first_chunk::<5>()?;
        let data_type = ZclDataType::from_u8(tag)?;
        // Reportable change only for analog types
        let (reportable_change, change_len) = if is_analog_type(data_type) {
            let (change, consumed) = ZclValue::deserialize(data_type, after_intervals)?;
            (Some(change), consumed)
        } else {
            (None, 0)
        };
        let config = Self {
            attribute_id,
            data_type,
            direction,
            max_interval: u16::from_le_bytes([max_low, max_high]),
            min_interval: u16::from_le_bytes([min_low, min_high]),
            reportable_change,
        };
        Some((config, change_len.saturating_add(8)))
    }
}

impl ReportState {
    /// Whether a report of `current` is due.
    fn report_due(&self, current: &ZclValue) -> bool {
        if self.forced {
            return true;
        }
        if self.config.max_interval == 0xFFFF {
            return false;
        }
        if self.config.max_interval != 0 && self.elapsed >= self.config.max_interval {
            return true;
        }
        if self.elapsed < self.config.min_interval {
            return false;
        }
        match (self.last_value.as_ref(), self.config.reportable_change.as_ref()) {
            (Some(last), Some(change)) => current.exceeds_threshold(last, change),
            (Some(last), None) => last != current,
            (None, _) => true,
        }
    }

    /// Record that `current` was reported.
    fn reported(&mut self, current: &ZclValue) {
        self.elapsed = 0;
        self.last_value = Some(current.clone());
        self.forced = false;
    }
}

impl Default for ReportingEngine {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl ReportingEngine {
    /// Check reports for a cluster using a type-erased attribute store (trait
    /// object).
    ///
    /// Appends due reports to the provided `out` vec. Used by the runtime to
    /// work with `dyn AttributeStoreAccess` without knowing the concrete `N`.
    #[inline]
    pub fn check_and_collect_dyn(
        &mut self,
        endpoint: u8,
        cluster_id: u16,
        store: &dyn AttributeStoreAccess,
        out: &mut heapless::Vec<AttributeReport, MAX_REPORT_CONFIGS>,
    ) {
        for state in &mut self.states {
            if state.config.direction != ReportDirection::Send {
                continue;
            }
            if state.endpoint != endpoint || state.cluster_id != cluster_id {
                continue;
            }

            let Some(current) = store.get(state.config.attribute_id) else { continue };

            if state.report_due(current) {
                state.reported(current);
                if let Some(definition) = store.find(state.config.attribute_id) {
                    // A full `out` drops the report, as the caller asked for
                    // no more.
                    out.push(AttributeReport {
                        data_type: definition.data_type,
                        id:        state.config.attribute_id,
                        value:     current.clone(),
                    })
                    .unwrap_or_else(drop);
                }
            }
        }
    }

    /// Check all configured reports and generate a `ReportAttributes` payload
    /// if any reports are due.
    #[inline]
    pub fn check_and_report<const N: usize>(&mut self, store: &AttributeStore<N>) -> Option<ReportAttributes> {
        self.check_and_report_filtered(None, None, store)
    }

    /// Check reports for a specific cluster and generate a `ReportAttributes`
    /// payload if any are due.
    #[inline]
    pub fn check_and_report_cluster<const N: usize>(
        &mut self,
        endpoint: u8,
        cluster_id: u16,
        store: &AttributeStore<N>,
    ) -> Option<ReportAttributes> {
        self.check_and_report_filtered(Some(endpoint), Some(cluster_id), store)
    }

    /// Check the reports of endpoint `filter_ep` and cluster `filter_cluster`
    /// (every endpoint or cluster for `None`) and generate a
    /// `ReportAttributes` payload if any are due.
    fn check_and_report_filtered<const N: usize>(
        &mut self,
        filter_ep: Option<u8>,
        filter_cluster: Option<u16>,
        store: &AttributeStore<N>,
    ) -> Option<ReportAttributes> {
        // As many reports as configurations.
        let mut reports: heapless::Vec<AttributeReport, MAX_REPORT_CONFIGS> = heapless::Vec::new();

        for state in &mut self.states {
            if state.config.direction != ReportDirection::Send {
                continue;
            }

            // Filter by endpoint/cluster if specified
            if let Some(endpoint) = filter_ep
                && state.endpoint != endpoint
            {
                continue;
            }
            if let Some(cluster) = filter_cluster
                && state.cluster_id != cluster
            {
                continue;
            }

            let Some(current) = store.get(state.config.attribute_id) else { continue };

            if state.report_due(current) {
                state.reported(current);
                if let Some(definition) = store.find(state.config.attribute_id) {
                    reports
                        .push(AttributeReport {
                            data_type: definition.data_type,
                            id:        state.config.attribute_id,
                            value:     current.clone(),
                        })
                        .unwrap_or_else(drop);
                }
            }
        }

        if reports.is_empty() { None } else { Some(ReportAttributes { reports }) }
    }

    /// Every stored configuration as `(endpoint, cluster_id, config)`, in
    /// insertion order. Used to snapshot the engine for persistence.
    #[inline]
    pub fn configs(&self) -> impl Iterator<Item = (u8, u16, &ReportingConfig)> {
        self.states.iter().map(|state| (state.endpoint, state.cluster_id, &state.config))
    }

    /// Add or replace a reporting configuration (legacy, no cluster tracking).
    ///
    /// # Errors
    ///
    /// `InsufficientSpace` when [`MAX_REPORT_CONFIGS`] other configurations
    /// are stored.
    #[inline]
    pub fn configure(&mut self, config: ReportingConfig) -> Result<(), ZclStatus> {
        self.configure_for_cluster(0, 0, config)
    }

    /// Add or replace a reporting configuration for a specific cluster.
    ///
    /// # Errors
    ///
    /// `InsufficientSpace` when [`MAX_REPORT_CONFIGS`] other configurations
    /// are stored.
    #[inline]
    pub fn configure_for_cluster(
        &mut self,
        endpoint: u8,
        cluster_id: u16,
        config: ReportingConfig,
    ) -> Result<(), ZclStatus> {
        // Replace existing config for the same attribute on the same cluster
        for state in &mut self.states {
            if state.endpoint == endpoint
                && state.cluster_id == cluster_id
                && state.config.attribute_id == config.attribute_id
                && state.config.direction == config.direction
            {
                state.config = config;
                state.elapsed = 0;
                state.last_value = None;
                state.forced = false;
                return Ok(());
            }
        }
        self.states
            .push(ReportState { cluster_id, config, elapsed: 0, endpoint, forced: false, last_value: None })
            .or(Err(ZclStatus::InsufficientSpace))
    }

    /// Count how many distinct clusters have reporting configured on an
    /// endpoint.
    #[inline]
    #[must_use = "the configurations are only counted"]
    pub fn configured_cluster_count(&self, endpoint: u8) -> usize {
        // As many clusters as configurations at most.
        let mut seen: heapless::Vec<u16, MAX_REPORT_CONFIGS> = heapless::Vec::new();
        for state in &self.states {
            if state.endpoint == endpoint && !seen.contains(&state.cluster_id) {
                seen.push(state.cluster_id).unwrap_or_else(drop);
            }
        }
        seen.len()
    }

    /// Make every locally-sent report due on the next reporting pass.
    ///
    /// This bypasses the configured minimum interval and value-change
    /// threshold exactly once, including when automatic reporting is disabled.
    /// It is intended for explicit operator actions such as a device button
    /// requesting an immediate telemetry snapshot.
    #[inline]
    pub fn force_all_due(&mut self) {
        for state in &mut self.states {
            if state.config.direction == ReportDirection::Send {
                state.forced = true;
            }
        }
    }

    /// Look up the reporting configuration for a specific attribute.
    #[inline]
    #[must_use = "the configuration is only looked up"]
    pub fn get_config(
        &self,
        endpoint: u8,
        cluster_id: u16,
        direction: ReportDirection,
        attr_id: AttributeId,
    ) -> Option<&ReportingConfig> {
        self.states
            .iter()
            .find(|state| {
                state.endpoint == endpoint
                    && state.cluster_id == cluster_id
                    && state.config.direction == direction
                    && state.config.attribute_id == attr_id
            })
            .map(|state| &state.config)
    }

    /// Check if any reporting has been configured for a specific cluster.
    ///
    /// Returns `true` if at least one attribute on this cluster/endpoint has
    /// a reporting configuration. Useful for detecting when ZHA has completed
    /// its Configure Reporting step for a given cluster (interview detection).
    #[inline]
    #[must_use = "the configurations are only queried"]
    pub fn has_cluster_configured(&self, endpoint: u8, cluster_id: u16) -> bool {
        self.states.iter().any(|state| state.endpoint == endpoint && state.cluster_id == cluster_id)
    }

    /// An engine without configurations.
    #[inline]
    #[must_use = "the engine is only built"]
    pub const fn new() -> Self { Self { states: heapless::Vec::new() } }

    /// Advance all timers by `elapsed_secs`.
    #[inline]
    pub fn tick(&mut self, elapsed_secs: u16) {
        for state in &mut self.states {
            state.elapsed = state.elapsed.saturating_add(elapsed_secs);
        }
    }
}

impl ReadReportingConfigRequest {
    /// Parse a non-empty sequence of complete reporting records.
    #[inline]
    #[must_use = "the request is only parsed"]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let (record_bytes, remainder) = data.as_chunks::<3>();
        if record_bytes.is_empty() || !remainder.is_empty() {
            return None;
        }
        let mut records = heapless::Vec::new();
        for &[direction_code, id_low, id_high] in record_bytes {
            let direction = ReportDirection::from_code(direction_code)?;
            let attribute_id = AttributeId(u16::from_le_bytes([id_low, id_high]));
            records.push(ReadReportingConfigRecord { attribute_id, direction }).ok()?;
        }
        Some(Self { records })
    }
}

impl ReadReportingConfigResponse {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(records: heapless::Vec<ReadReportingConfigResponseRecord, MAX_REPORT_CONFIGS>) -> Self {
        Self { records }
    }

    /// Serialize the response to ZCL payload bytes.
    /// Direction-aware: Send records get `data_type`/min/max/change,
    /// Receive records get timeout only (per ZCL spec §2.5.7.1.6).
    ///
    /// Only complete records are written: serialization stops at the first
    /// record that does not fit, so the payload carries as many records as
    /// fit and stays well-formed. Never panics.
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

impl ReadReportingConfigResponseRecord {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        attribute_id: AttributeId,
        config: Option<ReportingConfig>,
        direction: ReportDirection,
        status: ZclStatus,
        timeout: Option<u16>,
    ) -> Self {
        Self { attribute_id, config, direction, status, timeout }
    }

    /// Append one complete record to `out`, or `None` if it does not fit.
    fn serialize_into(&self, out: &mut PayloadWriter<'_>) -> Option<()> {
        let direction = u8::from(self.direction);
        let [id_low, id_high] = self.attribute_id.0.to_le_bytes();
        let failure = [u8::from(ZclStatus::Failure), direction, id_low, id_high];
        if self.status != ZclStatus::Success {
            return out.put(&[u8::from(self.status), direction, id_low, id_high]);
        }
        let success = u8::from(ZclStatus::Success);
        match (self.direction, self.config.as_ref(), self.timeout) {
            (ReportDirection::Send, Some(config), _) => {
                let [min_low, min_high] = config.min_interval.to_le_bytes();
                let [max_low, max_high] = config.max_interval.to_le_bytes();
                let record = [
                    success,
                    direction,
                    id_low,
                    id_high,
                    u8::from(config.data_type),
                    min_low,
                    min_high,
                    max_low,
                    max_high,
                ];
                // The reportable change field is present for analog types
                // only, and then it is mandatory.
                if !is_analog_type(config.data_type) {
                    return out.put(&record);
                }
                match config.reportable_change.as_ref() {
                    Some(change) => out.put_value(&record, change),
                    // Reported as a failure where the record would fit
                    // without its change.
                    None if out.fits(record.len()) => out.put(&failure),
                    None => None,
                }
            },
            (ReportDirection::Receive, _, Some(timeout)) => {
                let [low, high] = timeout.to_le_bytes();
                out.put(&[success, direction, id_low, id_high, low, high])
            },
            // A success record without its body cannot be encoded.
            _ => out.put(&failure),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribute::{AttributeAccess, AttributeDefinition};

    /// A Send configuration of U16 attribute `attribute_id`: 1 s minimum,
    /// 60 s maximum, a change of 1.
    const fn config(attribute_id: u16) -> ReportingConfig {
        ReportingConfig {
            attribute_id:      AttributeId(attribute_id),
            data_type:         ZclDataType::U16,
            direction:         ReportDirection::Send,
            max_interval:      60,
            min_interval:      1,
            reportable_change: Some(ZclValue::U16(1)),
        }
    }

    /// The wire code of `status`.
    const fn code(status: ZclStatus) -> u8 { u8::from(status) }

    #[test]
    fn configure_reporting_rejects_every_incomplete_record_prefix() {
        for complete in [&[0, 0, 0, 0x21, 30, 0, 60, 0, 1, 0][..], &[1, 0, 0, 30, 0][..]] {
            for len in 0..complete.len() {
                assert!(ConfigureReportingRequest::parse(assert_some!(complete.get(..len))).is_none());
            }
            assert_eq!(assert_some!(ConfigureReportingRequest::parse(complete)).configs.len(), 1);
        }
    }

    #[test]
    fn configure_reporting_does_not_accept_a_valid_prefix_with_a_truncated_tail() {
        let payload = [0, 0, 0, 0x21, 30, 0, 60, 0, 1, 0, 1, 1, 0, 30, 0];
        for len in 11..payload.len() {
            assert!(ConfigureReportingRequest::parse(assert_some!(payload.get(..len))).is_none());
        }
        assert_eq!(assert_some!(ConfigureReportingRequest::parse(&payload)).configs.len(), 2);
    }

    #[test]
    fn read_reporting_rejects_empty_payload_and_trailing_record_bytes() {
        let payload = [0, 0, 0, 1, 1, 0];
        for len in [0, 1, 2, 4, 5] {
            assert!(ReadReportingConfigRequest::parse(assert_some!(payload.get(..len))).is_none());
        }
        assert_eq!(assert_some!(ReadReportingConfigRequest::parse(&payload)).records.len(), 2);
    }

    /// An engine reporting attribute 0 of endpoint 1, cluster 0x0402 with
    /// the intervals `min` and `max`, and the store holding it (100).
    fn fixture(min: u16, max: u16) -> (ReportingEngine, AttributeStore<1>) {
        let mut cfg = config(0);
        cfg.min_interval = min;
        cfg.max_interval = max;
        let mut engine = ReportingEngine::new();
        assert_eq!(engine.configure_for_cluster(1, 0x0402, cfg), Ok(()));
        let mut store = AttributeStore::new();
        let measured =
            AttributeDefinition::new(AttributeId(0), ZclDataType::U16, AttributeAccess::Reportable, "measured");
        assert_eq!(store.register(measured, ZclValue::U16(100)), Ok(()));
        (engine, store)
    }

    /// Whether a report of endpoint 1, cluster 0x0402 is due, through the
    /// type-erased path when `dynamic`.
    fn reports_due(engine: &mut ReportingEngine, store: &AttributeStore<1>, dynamic: bool) -> bool {
        if dynamic {
            let mut out = heapless::Vec::new();
            engine.check_and_collect_dyn(1, 0x0402, store, &mut out);
            !out.is_empty()
        } else {
            engine.check_and_report_cluster(1, 0x0402, store).is_some()
        }
    }

    #[test]
    fn zero_max_reports_changes_only_after_the_minimum_interval() {
        for dynamic in [false, true] {
            let (mut engine, mut store) = fixture(30, 0);
            assert!(!reports_due(&mut engine, &store, dynamic));
            engine.tick(29);
            assert!(!reports_due(&mut engine, &store, dynamic));
            engine.tick(1);
            assert!(reports_due(&mut engine, &store, dynamic));
            assert!(!reports_due(&mut engine, &store, dynamic));
            assert_ok!(store.set_raw(AttributeId(0), ZclValue::U16(101)));
            engine.tick(29);
            assert!(!reports_due(&mut engine, &store, dynamic));
            engine.tick(1);
            assert!(reports_due(&mut engine, &store, dynamic));
            engine.tick(u16::MAX);
            assert!(!reports_due(&mut engine, &store, dynamic));
        }
    }

    #[test]
    fn disabled_reporting_ignores_initial_value_changes_and_elapsed_saturation() {
        for dynamic in [false, true] {
            let (mut engine, mut store) = fixture(0, 0xFFFF);
            assert!(!reports_due(&mut engine, &store, dynamic));
            assert_ok!(store.set_raw(AttributeId(0), ZclValue::U16(101)));
            engine.tick(u16::MAX);
            assert!(!reports_due(&mut engine, &store, dynamic));
            engine.tick(1);
            assert!(!reports_due(&mut engine, &store, dynamic));
        }
    }

    #[test]
    fn explicit_force_reports_once_even_when_automatic_reporting_is_disabled() {
        for dynamic in [false, true] {
            for max in [0, 600, 0xFFFF] {
                let (mut engine, store) = fixture(30, max);
                engine.force_all_due();
                assert!(reports_due(&mut engine, &store, dynamic));
                assert!(!reports_due(&mut engine, &store, dynamic));
                engine.tick(29);
                assert!(!reports_due(&mut engine, &store, dynamic));
            }
        }
    }

    #[test]
    fn reconfiguring_clears_a_pending_explicit_force() {
        for dynamic in [false, true] {
            let (mut engine, store) = fixture(30, 60);
            engine.force_all_due();
            let mut cfg = config(0);
            cfg.max_interval = 0xFFFF;
            assert_ok!(engine.configure_for_cluster(1, 0x0402, cfg));
            assert!(!reports_due(&mut engine, &store, dynamic));
        }
    }

    #[test]
    fn ordinary_periodic_deadlines_still_report_unchanged_values() {
        for dynamic in [false, true] {
            let (mut engine, store) = fixture(30, 60);
            engine.tick(30);
            assert!(reports_due(&mut engine, &store, dynamic));
            engine.tick(59);
            assert!(!reports_due(&mut engine, &store, dynamic));
            engine.tick(1);
            assert!(reports_due(&mut engine, &store, dynamic));
        }
    }

    #[test]
    fn capacity_features_select_the_smallest_requested_table() {
        assert_eq!(MAX_REPORT_CONFIGS, 16);
    }

    #[test]
    fn reporting_overflow_is_explicit() {
        let mut engine = ReportingEngine::new();
        let max = assert_ok!(u16::try_from(MAX_REPORT_CONFIGS));
        for index in 0..max {
            assert_eq!(engine.configure_for_cluster(1, index, config(index)), Ok(()));
        }
        assert_eq!(engine.configure_for_cluster(1, max, config(max)), Err(ZclStatus::InsufficientSpace));
    }

    #[test]
    fn report_attributes_serializes_complete_records_only() {
        let string = ZclValue::CharString(assert_ok!(heapless::Vec::from_slice(&[b'r'; 32])));
        let mut reports = heapless::Vec::new();
        for id in 0..3_u16 {
            assert_ok!(reports.push(AttributeReport {
                data_type: ZclDataType::CharString,
                id:        AttributeId(id),
                value:     string.clone(),
            }));
        }
        let rpt = ReportAttributes { reports };
        for cap in 0..128 {
            let mut buf = [0_u8; 128];
            let len = rpt.serialize(assert_some!(buf.get_mut(..cap)));
            // 36 bytes per record (2 id + 1 type + 1 len + 32)
            assert_eq!(len, cap.div_euclid(36).min(3).saturating_mul(36), "cap {cap}");
            assert_eq!(rpt.records_fitting(cap), len.div_euclid(36));
            for record in assert_some!(buf.get(..len)).as_chunks::<36>().0 {
                assert_eq!(record.get(2..4), Some(&[u8::from(ZclDataType::CharString), 32][..]));
            }
        }
    }

    #[test]
    fn read_reporting_config_response_never_panics_and_stays_well_formed() {
        let mut records = heapless::Vec::new();
        let mut cfg64 = config(1);
        cfg64.data_type = ZclDataType::U64;
        cfg64.reportable_change = Some(ZclValue::U64(5));
        for (id, (direction, cfg, timeout)) in (0_u16..).zip([
            (ReportDirection::Send, Some(cfg64), None),
            (ReportDirection::Receive, None, Some(30_u16)),
            (ReportDirection::Send, Some(config(2)), None),
        ]) {
            assert_ok!(records.push(ReadReportingConfigResponseRecord {
                attribute_id: AttributeId(id),
                config: cfg,
                direction,
                status: ZclStatus::Success,
                timeout,
            }));
        }
        let resp = ReadReportingConfigResponse { records };
        // Record sizes: 4+5+8, 4+2, 4+5+2.
        let ends = [17_usize, 23, 34];
        for cap in 0..48 {
            let mut buf = [0_u8; 48];
            let len = resp.serialize(assert_some!(buf.get_mut(..cap)));
            let expected = ends.iter().copied().filter(|&end| end <= cap).max().unwrap_or(0);
            assert_eq!(len, expected, "cap {cap}");
        }
    }

    #[test]
    fn read_reporting_config_success_without_body_is_failure_and_digital_has_no_change() {
        let mut records = heapless::Vec::new();
        assert_ok!(records.push(ReadReportingConfigResponseRecord {
            attribute_id: AttributeId(7),
            config:       None,
            direction:    ReportDirection::Send,
            status:       ZclStatus::Success,
            timeout:      None,
        }));
        let mut digital = config(8);
        digital.data_type = ZclDataType::Bool;
        assert_ok!(records.push(ReadReportingConfigResponseRecord {
            attribute_id: AttributeId(8),
            config:       Some(digital),
            direction:    ReportDirection::Send,
            status:       ZclStatus::Success,
            timeout:      None,
        }));
        // Analog type with no stored reportable change: cannot be encoded.
        let mut analog = config(9);
        analog.reportable_change = None;
        assert_ok!(records.push(ReadReportingConfigResponseRecord {
            attribute_id: AttributeId(9),
            config:       Some(analog),
            direction:    ReportDirection::Send,
            status:       ZclStatus::Success,
            timeout:      None,
        }));
        let mut buf = [0_u8; 32];
        let len = ReadReportingConfigResponse { records }.serialize(&mut buf);
        assert_eq!(
            buf.get(..len),
            Some(
                &[
                    code(ZclStatus::Failure),
                    0,
                    7,
                    0,
                    code(ZclStatus::Success),
                    0,
                    8,
                    0,
                    u8::from(ZclDataType::Bool),
                    1,
                    0,
                    60,
                    0,
                    code(ZclStatus::Failure),
                    0,
                    9,
                    0
                ][..]
            )
        );
    }

    #[test]
    fn reporting_record_encode_is_the_inverse_of_parse() {
        let send = ReportingConfig {
            attribute_id:      AttributeId(0),
            data_type:         ZclDataType::I16,
            direction:         ReportDirection::Send,
            max_interval:      900,
            min_interval:      30,
            reportable_change: Some(ZclValue::I16(50)),
        };
        let digital = ReportingConfig { data_type: ZclDataType::Bool, reportable_change: None, ..send };
        let receive = ReportingConfig {
            attribute_id:      AttributeId(7),
            data_type:         ZclDataType::NoData,
            direction:         ReportDirection::Receive,
            max_interval:      120,
            min_interval:      0,
            reportable_change: None,
        };
        for (config, expected_len) in [(send, 10), (digital, 8), (receive, 5)] {
            let mut buf = [0_u8; 16];
            let len = assert_some!(config.encode_record(&mut buf));
            assert_eq!(len, expected_len);
            let (parsed, consumed) = assert_some!(ReportingConfig::parse_record(assert_some!(buf.get(..len))));
            assert_eq!(consumed, len);
            assert_eq!(parsed.direction, config.direction);
            assert_eq!(parsed.attribute_id, config.attribute_id);
            assert_eq!(parsed.data_type, config.data_type);
            assert_eq!(parsed.min_interval, config.min_interval);
            assert_eq!(parsed.max_interval, config.max_interval);
            assert_eq!(parsed.reportable_change, config.reportable_change);
            for short in 0..len {
                assert!(config.encode_record(assert_some!(buf.get_mut(..short))).is_none());
            }
        }
    }

    #[test]
    fn analog_record_without_change_cannot_be_encoded() {
        let mut config = config(0);
        config.reportable_change = None;
        assert!(config.encode_record(&mut [0_u8; 16]).is_none());
    }

    #[test]
    fn engine_lists_every_configuration_in_insertion_order() {
        let mut engine = ReportingEngine::new();
        assert_ok!(engine.configure_for_cluster(1, 0x0402, config(0)));
        assert_ok!(engine.configure_for_cluster(2, 0x0405, config(1)));
        let mut replacement = config(0);
        replacement.max_interval = 300;
        assert_ok!(engine.configure_for_cluster(1, 0x0402, replacement));
        let listed: heapless::Vec<_, 4> = engine
            .configs()
            .map(|(endpoint, cluster, cfg)| (endpoint, cluster, cfg.attribute_id.0, cfg.max_interval))
            .collect();
        assert_eq!(listed.as_slice(), &[(1, 0x0402, 0, 300), (2, 0x0405, 1, 60)]);
    }
}
