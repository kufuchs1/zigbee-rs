use super::{ApplicationDescription, AttributeRecord, DataPoint, Error, ReportDescriptor};

/// Temperature report 0 (timeout 60 s): Temperature Measurement server,
/// `MeasuredValue` (int16) at offset 0.
pub const TEMPERATURE: [u8; 13] = [
    0x00, 0x01, 0x3C, 0x00, 0x08, // id 0, timeout 60 s, 8 octets
    0x08, 0x02, 0x04, // server, 1 record, cluster 0x0402
    0x00, 0x00, 0x29, 0x11, 0x00, // MeasuredValue int16, reported at 0
];

/// Report 1: Relative Humidity `MeasuredValue` at offset 0 plus a fixed
/// `ClusterRevision`, and a manufacturer-specific attribute at offset 2.
pub const HUMIDITY: [u8; 27] = [
    0x01, 0x00, 0x18, // id 1, no timeout, 24 octets
    0x09, 0x05, 0x04, // server, 2 records, cluster 0x0405
    0x00, 0x00, 0x21, 0x11, 0x00, // MeasuredValue uint16 at 0
    0xFD, 0xFF, 0x21, 0x22, 0x01, 0x00, // ClusterRevision = 1 (fixed)
    0x18, 0x00, 0xFC, 0x34, 0x12, // server, manufacturer 0x1234, 0xFC00
    0x01, 0x00, 0x20, 0x11, 0x02, // attribute 0x0001 uint8 at 2
];

/// An Application Description payload: `total` reports in total, the
/// descriptors `reports` in this frame.
pub fn frame(total: u8, reports: &[&[u8]]) -> heapless::Vec<u8, 104> {
    let mut payload = heapless::Vec::new();
    let count = u8::try_from(reports.len()).unwrap_or(u8::MAX);
    assert!(payload.extend_from_slice(&[total, count]).is_ok(), "header");
    for report in reports {
        assert!(payload.extend_from_slice(report).is_ok(), "the descriptors fit");
    }
    payload
}

/// The report descriptors of `description`, at most four.
fn reports_of<'desc>(description: &ApplicationDescription<'desc>) -> heapless::Vec<ReportDescriptor<'desc>, 4> {
    description.iter().collect()
}

/// The data points of `report`, at most four.
fn points_of<'desc>(report: &ReportDescriptor<'desc>) -> heapless::Vec<DataPoint<'desc>, 4> { report.iter().collect() }

/// The attribute records of `point`, at most four.
fn records_of<'desc>(point: &DataPoint<'desc>) -> heapless::Vec<AttributeRecord<'desc>, 4> { point.iter().collect() }

#[test]
fn decodes_two_reports() {
    let payload = frame(2, &[&TEMPERATURE, &HUMIDITY]);
    let description = assert_ok!(ApplicationDescription::decode(&payload));
    assert_eq!((description.total_reports, description.report_count), (2, 2));
    let reports = reports_of(&description);
    let [temperature, humidity] = assert_ok!(<[ReportDescriptor<'_>; 2]>::try_from(reports.as_slice()));
    assert_eq!(temperature.report_id, 0);
    assert_eq!(temperature.timeout, Some(60));
    assert_eq!(temperature.raw, &TEMPERATURE);
    let points = points_of(&temperature);
    let [measured] = assert_ok!(<[DataPoint<'_>; 1]>::try_from(points.as_slice()));
    assert!(measured.server);
    assert_eq!((measured.cluster_id, measured.manufacturer_id), (0x0402, None));
    assert_eq!(records_of(&measured).as_slice(), &[AttributeRecord {
        attribute_id: 0x0000,
        data_type:    0x29,
        offset:       Some(0),
        value:        None,
    }]);

    assert_eq!(humidity.report_id, 1);
    assert_eq!(humidity.timeout, None);
    assert_eq!(humidity.raw, &HUMIDITY);
    let humidity_points = points_of(&humidity);
    let [standard, manufacturer] = assert_ok!(<[DataPoint<'_>; 2]>::try_from(humidity_points.as_slice()));
    assert_eq!(standard.cluster_id, 0x0405);
    let standard_records = records_of(&standard);
    let [_, revision] = assert_ok!(<[AttributeRecord<'_>; 2]>::try_from(standard_records.as_slice()));
    assert_eq!(revision.attribute_id, 0xFFFD);
    assert_eq!((revision.offset, revision.value), (None, Some(&[0x01, 0x00][..])));
    assert_eq!((manufacturer.cluster_id, manufacturer.manufacturer_id), (0xFC00, Some(0x1234)));
    let first = assert_some!(manufacturer.iter().next());
    assert_eq!((first.attribute_id, first.offset), (0x0001, Some(2)));
}

#[test]
fn one_report_of_several() {
    let payload = frame(3, &[&HUMIDITY]);
    let description = assert_ok!(ApplicationDescription::decode(&payload));
    assert_eq!((description.total_reports, description.report_count), (3, 1));
    assert_eq!(description.iter().next().map(|report| report.report_id), Some(1));
}

#[test]
fn rejects_malformed_descriptions() {
    // No report, or more reports in the frame than in total.
    assert_eq!(ApplicationDescription::decode(&[1, 0]), Err(Error::Unsupported));
    let too_many = frame(1, &[&TEMPERATURE, &HUMIDITY]);
    assert_eq!(ApplicationDescription::decode(&too_many), Err(Error::Unsupported));
    // Truncated descriptor and trailing octets.
    let truncated = frame(1, &[TEMPERATURE.split_last().map_or(&[][..], |(_, head)| head)]);
    assert_eq!(ApplicationDescription::decode(&truncated), Err(Error::Truncated));
    let mut trailing = frame(1, &[&TEMPERATURE]);
    assert!(trailing.push(0).is_ok(), "one more octet fits");
    assert_eq!(ApplicationDescription::decode(&trailing), Err(Error::TrailingBytes));
    // A report without data points is shorter than MIN_REPORT_LEN.
    assert_eq!(ApplicationDescription::decode(&[1, 1, 0, 0, 0]), Err(Error::Unsupported));
    // "Value present" without a value, and a value without the flag.
    for options in [0x31, 0x01] {
        let mut bad = TEMPERATURE;
        *assert_some!(bad.get_mut(11)) = options;
        let payload = frame(1, &[&bad]);
        assert_eq!(ApplicationDescription::decode(&payload), Err(Error::Unsupported), "options {options:#04X}");
    }
    // A data point that overruns the report's remaining length.
    let mut overrun = TEMPERATURE;
    *assert_some!(overrun.get_mut(4)) = 7;
    let payload = frame(1, &[assert_some!(overrun.get(..12))]);
    assert_eq!(ApplicationDescription::decode(&payload), Err(Error::Truncated));
}

#[test]
fn pairing_configuration_parts() {
    let mut reports = heapless::Vec::<u8, 64>::new();
    assert!(reports.extend_from_slice(&TEMPERATURE).is_ok(), "the temperature report fits");
    assert!(reports.extend_from_slice(&HUMIDITY).is_ok(), "the humidity report fits");
    let description = assert_ok!(ApplicationDescription::from_parts(2, 2, &reports));
    assert_eq!(description.iter().count(), 2);
    assert_eq!(ApplicationDescription::from_parts(2, 1, &reports), Err(Error::TrailingBytes));
}
