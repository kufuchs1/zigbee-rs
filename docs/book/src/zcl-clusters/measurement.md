# Measurement & Sensing Clusters

Temperature Measurement is the one measurement cluster zigbee-rs keeps; the
runtime's reporting tests use it as their fixture. Measurement clusters are **server-side, read-only** clusters used by sensors. They share a common pattern: a `MeasuredValue` attribute (reportable) plus `MinMeasuredValue` and `MaxMeasuredValue` bounds. The application updates the measured value via a setter method; the runtime handles attribute reads and reporting.

None of these clusters define cluster-specific commands — `handle_command()` always returns `UnsupClusterCommand`.

---

## Temperature Measurement (0x0402)

Values in **0.01°C** units (e.g. 2250 = 22.50°C).

| Attribute | ID | Type | Access | Description |
|-----------|----|------|--------|-------------|
| MeasuredValue | `0x0000` | I16 | Report | Current temperature × 100 |
| MinMeasuredValue | `0x0001` | I16 | Read | Minimum measurable |
| MaxMeasuredValue | `0x0002` | I16 | Read | Maximum measurable |
| Tolerance | `0x0003` | U16 | Read | Measurement tolerance |

```rust
use zigbee_zcl::clusters::temperature::TemperatureCluster;

let mut temp = TemperatureCluster::new(-4000, 8500); // -40°C to 85°C
temp.set_temperature(2250); // 22.50°C
```

---

## Common Sensor Pattern

All measurement clusters follow the same usage pattern:

```rust
// 1. Declare the server cluster on an endpoint via the builder
let mut device = ZigbeeDevice::builder(mac)
    .endpoint(1, 0x0104, DeviceId::TEMPERATURE_SENSOR, |ep| {
        ep.cluster_server(ClusterId::TEMPERATURE)
    })
    .build();

// 2. Create the cluster instance with min/max bounds
let mut sensor = TemperatureCluster::new(-4000, 8500);

// 3. In your sensor read callback, update the value:
sensor.set_temperature(read_adc_temperature());

// 4. Pass the instance to the runtime on every process/tick call
let mut clusters = [ClusterRef { endpoint: 1, cluster: &mut sensor }];
device.tick(elapsed_secs, &mut clusters).await;

// 5. The runtime handles:
//    - Read Attributes responses
//    - Attribute reporting (when configured)
//    - Discover Attributes responses
```

### Reporting Configuration Example

A coordinator typically configures measurement clusters to report on change:

```
Configure Reporting for TemperatureMeasurement (0x0402):
  Attribute: MeasuredValue (0x0000)
  Type: I16
  Min Interval: 30 seconds
  Max Interval: 300 seconds
  Reportable Change: 50 (= 0.50°C)
```

The `ReportingEngine` tracks the last reported value and sends a new report when:
- The value changes by more than 0.50°C **and** at least 30 seconds have passed, **or**
- 300 seconds have passed regardless of change
