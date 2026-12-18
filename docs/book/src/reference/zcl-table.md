# ZCL Cluster Table

Reference of the ZCL clusters `zigbee-zcl` implements: the ones the PMG24 NCP serves, plus Temperature Measurement as the reporting tests' fixture. Sorted by cluster ID and grouped by category.

---

## General Clusters

| ID | Name | Key Attributes | Key Commands | Module |
|----|------|----------------|--------------|--------|
| `0x0000` | **Basic** | `ZclVersion` (0x0000), `ManufacturerName` (0x0004), `ModelIdentifier` (0x0005), `DateCode` (0x0006), `PowerSource` (0x0007), `SwBuildId` (0x4000) | `ResetToFactoryDefaults` (0x00) | `basic` |
| `0x0003` | **Identify** | `IdentifyTime` (0x0000) | `Identify` (0x00), `IdentifyQuery` (0x01), `TriggerEffect` (0x40) | `identify` |
| `0x0004` | **Groups** | `NameSupport` (0x0000) | `AddGroup` (0x00), `ViewGroup` (0x01), `GetGroupMembership` (0x02), `RemoveGroup` (0x03), `RemoveAllGroups` (0x04), `AddGroupIfIdentifying` (0x05) | `groups` |
| `0x0005` | **Scenes** | `SceneCount` (0x0000), `CurrentScene` (0x0001), `CurrentGroup` (0x0002), `SceneValid` (0x0003) | `AddScene` (0x00), `ViewScene` (0x01), `RemoveScene` (0x02), `RemoveAllScenes` (0x03), `StoreScene` (0x04), `RecallScene` (0x05), `GetSceneMembership` (0x06) | `scenes` |
| `0x0006` | **On/Off** | `OnOff` (0x0000), `GlobalSceneControl` (0x4000), `OnTime` (0x4001), `OffWaitTime` (0x4002), `StartUpOnOff` (0x4003) | `Off` (0x00), `On` (0x01), `Toggle` (0x02), `OffWithEffect` (0x40), `OnWithRecallGlobalScene` (0x41), `OnWithTimedOff` (0x42) | `on_off` |
| `0x0020` | **Poll Control** | `CheckInInterval` (0x0000), `LongPollInterval` (0x0001), `ShortPollInterval` (0x0002), `FastPollTimeout` (0x0003) | `CheckIn` (0x00), `CheckInResponse` (0x00), `FastPollStop` (0x01), `SetLongPollInterval` (0x02), `SetShortPollInterval` (0x03) | `poll_control` |

---

## Measurement & Sensing Clusters

| ID | Name | Key Attributes | Key Commands | Module |
|----|------|----------------|--------------|--------|
| `0x0402` | **Temperature Measurement** | `MeasuredValue` (0x0000), `MinMeasuredValue` (0x0001), `MaxMeasuredValue` (0x0002), `Tolerance` (0x0003) | — | `temperature` |

---

## Security (IAS) Clusters

| ID | Name | Key Attributes | Key Commands | Module |
|----|------|----------------|--------------|--------|
| `0x0500` | **IAS Zone** | `ZoneState` (0x0000), `ZoneType` (0x0001), `ZoneStatus` (0x0002), `IasCieAddress` (0x0010), `ZoneId` (0x0011), `CurrentZoneSensitivityLevel` (0x0013) | **C→S:** `ZoneEnrollResponse` (0x00), `InitiateNormalOpMode` (0x01), `InitiateTestMode` (0x02) — **S→C:** `ZoneStatusChangeNotification` (0x00), `ZoneEnrollRequest` (0x01) | `ias_zone` |

---

## IAS Zone Types

Common `ZoneType` values for the IAS Zone cluster (0x0500):

| Value | Name | Typical Device |
|-------|------|----------------|
| `0x0000` | Standard CIE | CIE device |
| `0x000D` | Motion Sensor | PIR sensor |
| `0x0015` | Contact Switch | Door/window sensor |
| `0x0028` | Fire Sensor | Smoke detector |
| `0x002A` | Water Sensor | Leak detector |
| `0x002B` | CO Sensor | Carbon monoxide detector |
| `0x002C` | Personal Emergency | Panic button |
| `0x002D` | Vibration / Movement Sensor | Vibration sensor |
| `0x010F` | Remote Control | Keyfob |
| `0x0115` | Key Fob | Key fob |
| `0x021D` | Keypad | Security keypad |
| `0x0225` | Standard Warning | Siren/strobe |
