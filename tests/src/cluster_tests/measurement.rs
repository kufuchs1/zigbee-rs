//! Measurement cluster: Temperature.

use zigbee_zcl::{
    ClusterId,
    clusters::{
        Cluster as _,
        temperature::{ATTR_MEASURED_VALUE, TemperatureCluster},
    },
    data_types::ZclValue,
};

#[test]
fn temperature_cluster_set_and_read() {
    let mut cluster = TemperatureCluster::new(-4000, 12500);
    cluster.set_temperature(2350);
    assert_eq!(cluster.attributes().get(ATTR_MEASURED_VALUE), Some(&ZclValue::I16(2350)));
    assert_eq!(cluster.cluster_id(), ClusterId::TEMPERATURE);
}
