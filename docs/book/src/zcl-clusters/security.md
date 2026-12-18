# Security Clusters

The IAS Zone cluster for intrusion and alarm sensors.

---

## IAS Zone (0x0500)

The primary security cluster for intrusion/alarm sensors. Implements a state machine for zone enrollment with a CIE (Control and Indicating Equipment).

### Attributes

| Attribute | ID | Type | Access | Description |
|-----------|----|------|--------|-------------|
| ZoneState | `0x0000` | Enum8 | Read | NotEnrolled(0) / Enrolled(1) |
| ZoneType | `0x0001` | Enum16 | Read | Sensor type code |
| ZoneStatus | `0x0002` | Bitmap16 | Read | Alarm and tamper bits |
| IAS_CIE_Address | `0x0010` | IeeeAddr | R/W | CIE's IEEE address |
| ZoneID | `0x0011` | U8 | Read | Assigned zone ID |
| NumberOfZoneSensitivityLevelsSupported | `0x0012` | U8 | Read | Supported sensitivity levels |
| CurrentZoneSensitivityLevel | `0x0013` | U8 | R/W | Active sensitivity |

### Zone Types

| Value | Type |
|-------|------|
| `0x0000` | Standard CIE |
| `0x000D` | Motion Sensor |
| `0x0015` | Contact Switch |
| `0x0028` | Fire Sensor |
| `0x002A` | Water Sensor |
| `0x002B` | CO Sensor |
| `0x002C` | Personal Emergency |
| `0x002D` | Vibration / Movement Sensor |
| `0x010F` | Remote Control |
| `0x0115` | Key Fob |
| `0x021D` | Keypad |
| `0x0225` | Standard Warning |

### Zone Status Bits

| Bit | Meaning |
|-----|---------|
| 0 | Alarm1 (zone-type specific) |
| 1 | Alarm2 (zone-type specific) |
| 2 | Tamper |
| 3 | Battery low |
| 4 | Supervision reports |
| 5 | Restore reports |
| 6 | Trouble |
| 7 | AC (mains) fault |

### Enrollment Flow

```
Device                           CIE
  │                               │
  │  Write IAS_CIE_Address ◄──────┤
  │                               │
  ├──── Zone Enroll Request ─────►│
  │     (zone_type + mfr_code)    │
  │                               │
  │  Zone Enroll Response ◄───────┤
  │  (status=0x00, zone_id)       │
  │                               │
  │  [ZoneState → Enrolled]       │
  │                               │
  ├── Zone Status Change Notif ──►│
  │   (alarm bits + zone_id)      │
```

### Usage

```rust
use zigbee_zcl::clusters::ias_zone::*;

// Motion sensor
let mut zone = ias_zone::Server::new(ZONE_TYPE_MOTION_SENSOR);

// CIE writes its address during setup:
zone.set_cie_address(0x00124B0012345678);

// Build enrollment request to send to CIE:
let enroll_payload = zone.build_zone_enroll_request(0x1234); // mfr code

// After CIE responds with ZoneEnrollResponse(success, zone_id=5):
// handle_command_from() accepts it only if the source IEEE matches
// IAS_CIE_Address (else Failure), then sets ZoneState=Enrolled, ZoneID=5.
// A non-zero enroll status leaves the zone NotEnrolled (ZoneID=0xFF).

// When motion detected:
zone.set_zone_status(0x0001); // Alarm1
let notif = zone.build_zone_status_change_notification();
// Send as cluster-specific command 0x00 (server→client)

// Check enrollment:
if zone.is_enrolled() {
    // Device is enrolled and can send notifications
}
```

---
