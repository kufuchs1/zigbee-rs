# General Clusters

General clusters provide core functionality required by most Zigbee devices. This chapter covers the general clusters zigbee-rs implements: Basic,
Identify, Groups, Scenes, On/Off and Poll Control.

---

## Basic (0x0000)

**Mandatory for all Zigbee devices.** Exposes identity and version information.

| Attribute | ID | Type | Access | Description |
|-----------|----|------|--------|-------------|
| ZCLVersion | `0x0000` | U8 | Read | ZCL revision (8) |
| ApplicationVersion | `0x0001` | U8 | Read | Application version |
| StackVersion | `0x0002` | U8 | Read | Stack version |
| HWVersion | `0x0003` | U8 | Read | Hardware version |
| ManufacturerName | `0x0004` | CharString | Read | Manufacturer name |
| ModelIdentifier | `0x0005` | CharString | Read | Model identifier |
| DateCode | `0x0006` | CharString | Read | Date code |
| PowerSource | `0x0007` | Enum8 | Read | Power source (0x01=mains, 0x03=battery) |
| LocationDescription | `0x0010` | CharString | R/W | User-settable location |
| SWBuildID | `0x4000` | CharString | Read | Software build identifier |

**Commands:** `ResetToFactoryDefaults` (0x00)

```rust
use zigbee_zcl::clusters::basic::{BasicCluster, PowerSource};

let basic = BasicCluster::new(
    "zigbee-rs",     // manufacturer
    "MyDevice",      // model
    "20250101",      // date code
    "1.0.0",         // sw build
    PowerSource::Battery,
);
```

`BasicCluster::new_with_application_version()` additionally sets
ApplicationVersion (default 1). Strings longer than `MAX_STRING_LEN` are
truncated at a UTF-8 boundary.

Device applications normally configure this runtime-owned cluster through
`DeviceBuilder` rather than constructing a second instance.

---

## Identify (0x0003)

Allows a coordinator to make a device identify itself (e.g. blink an LED).

| Attribute | ID | Type | Access |
|-----------|----|------|--------|
| IdentifyTime | `0x0000` | U16 | R/W |

**Commands:** `Identify` (0x00), `IdentifyQuery` (0x01), `TriggerEffect` (0x40)

```rust
let endpoint = 1;
if device.is_identifying(endpoint) {
    toggle_led();
}
// Check for trigger effects:
if let Some((effect_id, variant)) = device.take_identify_effect(endpoint) {
    play_effect(effect_id, variant);
}
```

`ZigbeeDevice` owns and ticks the standard Identify cluster. Applications can
query it with `device.is_identifying(endpoint)` and consume trigger effects
with `device.take_identify_effect(endpoint)`.

---

## Groups (0x0004)

Manages group membership for multicast addressing.

| Attribute | ID | Type | Access |
|-----------|----|------|--------|
| NameSupport | `0x0000` | Bitmap8 | Read |

**Commands:** `AddGroup` (0x00), `ViewGroup` (0x01), `GetGroupMembership` (0x02), `RemoveGroup` (0x03), `RemoveAllGroups` (0x04), `AddGroupIfIdentifying` (0x05)

```rust
use zigbee_zcl::clusters::groups::{GroupsCluster, GroupAction};

let mut groups = GroupsCluster::new();
// After handling a command, check for APS table actions:
match groups.take_action() {
    GroupAction::Added(id) => aps_add_group(endpoint, id),
    GroupAction::Removed(id) => aps_remove_group(endpoint, id),
    GroupAction::RemovedAll => aps_remove_all_groups(endpoint),
    GroupAction::None => {},
}
```

---

## Scenes (0x0005)

Stores and recalls attribute snapshots (scenes) associated with groups.

| Attribute | ID | Type | Access |
|-----------|----|------|--------|
| SceneCount | `0x0000` | U8 | Read |
| CurrentScene | `0x0001` | U8 | Read |
| CurrentGroup | `0x0002` | U16 | Read |
| SceneValid | `0x0003` | Bool | Read |
| NameSupport | `0x0004` | Bitmap8 | Read |
| LastConfiguredBy | `0x0005` | IEEE | Read |

**Commands:** `AddScene` (0x00), `ViewScene` (0x01), `RemoveScene` (0x02), `RemoveAllScenes` (0x03), `StoreScene` (0x04), `RecallScene` (0x05), `GetSceneMembership` (0x06)

The cluster maintains a fixed-capacity scene table (16 entries) with extension data for attribute snapshots.

```rust
use zigbee_zcl::clusters::scenes::ScenesCluster;

let scenes = ScenesCluster::new();
// scene_count() returns number of active scenes
```

---

## On/Off (0x0006)

The most common actuator cluster — controls a boolean on/off state.

| Attribute | ID | Type | Access | Description |
|-----------|----|------|--------|-------------|
| OnOff | `0x0000` | Bool | Report | Current state |
| GlobalSceneControl | `0x4000` | Bool | Read | Global scene recall flag |
| OnTime | `0x4001` | U16 | R/W | Timed-on remaining (1/10s) |
| OffWaitTime | `0x4002` | U16 | R/W | Off-wait remaining (1/10s) |
| StartUpOnOff | `0x4003` | Enum8 | R/W | Startup behavior |

**Commands:** `Off` (0x00), `On` (0x01), `Toggle` (0x02), `OffWithEffect` (0x40), `OnWithRecallGlobalScene` (0x41), `OnWithTimedOff` (0x42)

```rust
use zigbee_zcl::clusters::on_off::OnOffCluster;

let mut on_off = OnOffCluster::new();
assert!(!on_off.is_on());

// In the 100ms timer callback:
on_off.tick(); // manages OnTime/OffWaitTime timers

// On startup:
on_off.apply_startup(previous_state);
```

---

## Poll Control (0x0020)

Manages polling intervals for sleepy end devices.

| Attribute | ID | Type | Access |
|-----------|----|------|--------|
| CheckInInterval | `0x0000` | U32 | R/W |
| LongPollInterval | `0x0001` | U32 | Read |
| ShortPollInterval | `0x0002` | U16 | Read |
| FastPollTimeout | `0x0003` | U16 | R/W |
| CheckInIntervalMin / LongPollIntervalMin | `0x0004` / `0x0005` | U32 | Read |
| FastPollTimeoutMax | `0x0006` | U16 | Read |

**Commands:** C→S `CheckInResponse` (0x00), `FastPollStop` (0x01),
`SetLongPollInterval` (0x02), `SetShortPollInterval` (0x03); S→C `CheckIn` (0x00).

```rust
use zigbee_zcl::clusters::poll_control::PollControlCluster;

let mut poll = PollControlCluster::new();
if poll.tick() { // call every 250 ms (quarter-second)
    let payload = poll.trigger_checkin(); // send as CheckIn (0x00)
}
```

`PollControlCluster::with_config(PollControlConfig { .. })` sets the
power-on attribute values and the ranges a client may write or request
(check-in minimum, long-poll min/max, fast-poll timeout maximum). Commands
outside those ranges return `INVALID_VALUE`. `take_fast_poll_event()`
reports Check-in Response fast-poll starts and Fast Poll Stop to the
application, which owns the actual poll period. `sensor-sed-app` services
this through `SensorProfile::poll_control_mut`.

`state()` / `restore_state()` expose the client-changeable values
(`PollControlState`: CheckInInterval, LongPollInterval, ShortPollInterval,
FastPollTimeout). `restore_state` validates them together against the
product's `PollControlConfig` limits and refuses an inconsistent state.
`zigbee_runtime::reporting_store::ReportingPersistence::{restore_with,
sync_with}` persists them as an optional 13-byte section of the reporting
snapshot, bound to the joined extended PAN ID; without a persistence
backend the values revert to the product defaults after a reset.

---

## Common Pattern

All general clusters follow the same pattern:

```rust
use zigbee_zcl::clusters::Cluster;

// 1. Create the cluster
let mut cluster = OnOffCluster::new();

// 2. The runtime dispatches foundation commands automatically
//    (read attributes, write attributes, reporting, discovery)

// 3. Cluster-specific commands go through handle_command():
let result = cluster.handle_command(CommandId(0x02), &[]); // Toggle

// 4. Read attributes from application code:
let val = cluster.attributes().get(AttributeId(0x0000));

// 5. If the cluster has a tick(), call it from your timer:
cluster.tick();
```
