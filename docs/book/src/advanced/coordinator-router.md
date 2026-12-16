# Coordinator and Router Applications

Logical role and hardware parent capability are compile-time types.

## Runtime roles

```rust,ignore
let end_device = ZigbeeDevice::builder(mac).build();
let relay = ZigbeeDevice::builder(mac).build_relay();
let parent = ZigbeeDevice::builder(parent_mac).build_router();
let coordinator = ZigbeeDevice::builder(parent_mac).build_coordinator();
```

| role | routes | admits children | MAC bound |
|---|---:|---:|---|
| `EndDevice` | no | no | `MacDriver` |
| `RelayRouter` | yes | no | `router` feature + `ParentMacDriver` |
| `Router` | yes | yes | `router` feature + `ParentMacDriver` |

`router-app` requires centralized TCLK commissioning even with default
features disabled; its defaults additionally select distributed security and
groups. This does not select a routing role. A relay, parent-router, or
coordinator product must opt into routing explicitly:

```toml
router-app = { path = "../../apps/router", features = ["router"] }
```

`router` also enables `application-link-key-installation`.
`TrustCenterCoordinatorApp` additionally needs the `trust-center` feature
(which implies `router`).

An always-on End Device leaves that feature disabled, so the dependency graph
does not carry route, parent, or child-table capacities.

Parent-only APIs are not exposed to an end device or relay. A backend without
association responses, pending transactions, and indirect delivery cannot
construct or advertise any Router descriptor.

Only the shared `SoftMacCore<P, Parent<..>>` role and host-only `mock::Mac`
implement the sealed `ParentMacDriver`. The parent role advertises router
capability, and coordinator capability only with the `zigbee-mac` feature
`pan-coordinator`. The only real backend is the EFR32MG24
(`efr32s2::RouterMac` = `SoftMacCore<efr32s2::Phy, Parent<8, 8, 0>, 8>`);
the PMG24 network co-processor (`kufuchs1/pmg24_rust`) builds it with
`pan-coordinator` and runs `TrustCenterCoordinatorApp` on it.

## Application frontends

`apps/router` adds role-specific startup, persistence, and finite lifecycle:

| frontend | runtime role | children | startup |
|---|---|---|---|
| `AlwaysOnEndDeviceApp` | `EndDevice` | none | steering or persisted resume |
| `RelayRouterApp` | `RelayRouter` | `NoChildren` | steering or persisted resume |
| `ParentRouterApp` | `Router` | `PersistentChildren<C>` | steering or persisted resume |
| `DistributedRouterApp` | `Router` | `PersistentChildren<C>` | distributed formation or persisted-PAN restart |
| `CoordinatorApp` | `Router` | `PersistentChildren<C>` | formation or persisted-PAN restart |
| `TrustCenterCoordinatorApp` | `Router` | `PersistentChildren<C>` plus durable TC devices | centralized formation/restart and TC transaction recovery |

Relay and parent frontends cannot construct a coordinator formation future.
`DistributedRouterApp` can construct only router-owned distributed formation;
`CoordinatorApp` can construct only centralized coordinator formation. Their
pending Join/Toggle actions use the same statically selected path, so a
distributed product cannot accidentally fall back to centralized steering.

```rust,ignore
let mut app = RelayRouterApp::new(
    node::Node::new(&mut device, &mut security_store, &mut profile),
    NoChildren,
    &policy,
    RouterParts::new(status, supervisor, diagnostics),
)?;

app.initialize().await?;
loop {
    let events = app.step().await?;
    // Synchronize fitted relay/light hardware after profile command handling.
}
```

`run()` is the infinite convenience wrapper. `StepEvents` returns at most one
incoming event and one tick event from the bounded cycle.

### Leave and the commissioning button

After a Leave without rejoin (coordinator Mgmt_Leave or NWK Leave, Trust
Center Remove-Device, a remove-children cascade, or a local Leave) a joining
frontend commits factory-new state and makes no automatic network search.
`awaiting_commissioning_request()` reports this state until the composition
root calls `request_commissioning()`, normally from a button. The request also
skips a running join backoff and returns `false` (doing nothing) while joined
or while a factory reset is pending, so a product can route its ordinary
short-press action to it without breaking the joined behavior. A forming
coordinator re-forms immediately, `urgent_factory_reset_and_recommission()`
still steers immediately, and a power cycle of a factory-new node starts
steering with the policy backoff.

| product | gesture | after Leave without a press |
|---|---|---|
| a router with a button | short press requests commissioning; long hold factory-resets | waits |
| a router without a button | none | waits until power cycle |
| the PMG24 network co-processor | none: its host forms, opens and leaves the network over EZSP | waits for the host |

The per-board gestures of upstream's examples are in the history at
`09c8223`.

## Relay versus parent

### End device, relay and parent

A receiver-on End Device uses:

```text
AlwaysOnEndDeviceApp + EndDevice + NoChildren
```

It does not link routing, route maintenance, Link Status, child admission,
pending transactions, or indirect delivery.

A parent router uses `ParentRouterApp` over the parent MAC role (on the
EFR32MG24, `efr32s2::RouterMac`; the HAL's FRC interrupt sends the Imm-Ack
and sets Frame Pending from its source-match table):

```text
ParentRouterApp + Router + PersistentChildren
```

The app restores the child table only after network resume, clears stale
foreign/corrupt state, persists changes when dirty, and clears it before
factory-reset recommissioning.

### Distributed router

A product that owns a distributed-security PAN uses:

```text
DistributedRouterApp + Router + PersistentChildren
```

It must call `set_distributed_security_link_key()` with its certified
product key before `initialize()`. Formation without a provisioned key is
rejected. The public BDB `D0..DF` key is for test/certification images only.

## Coordinator startup

`CoordinatorApp::initialize()` selects one of two typed paths:

- no persisted commissioned state: form a network and persist PAN/key state;
- valid persisted coordinator state: restart the same PAN without re-forming
  or associating.

The `router-app` lifecycle tests host-test both paths with finite
initialization and steps.

Coordinator formation still requires a real entropy source and a
`ParentMacDriver`. A platform must not return fake entropy or silently accept
unsupported parent operations.

The current coordinator and Trust-Center server validation is mock/host-only.

`TrustCenterCoordinatorApp` adds the authoritative durable Trust Center. It
restores all individual link keys and counter reservations, re-applies the
security journal's APS replay floors against those keys, and only then resumes
pending security transactions and receive. A failed restore closes the barrier;
the next `step()` retries it before RX or ticking. `TrustCenterRuntime::poll()`
and security indications never implicitly initialize a missing key table.
`TrustCenterCoordinatorApp::initialize()` enters this barrier through
`TrustCenterRuntime::initialize_with_security_store(device, replay_store)`;
the separate restore/resume phases are private.
The app also exposes
`request_network_key_rotation().await`. The BDB
`trust_center_network_key_update_period` can trigger the same broadcast or
router-only unicast rotation automatically. The unicast router list is learned
from authenticated `Device_annce`; an incomplete list is reported explicitly.
Broadcast rotation also journals and restores forwarding to the coordinator's
own sleepy children. Products configure the profile maximum polling interval
before initialization; the TC propagation grace is at least 30 seconds and
never shorter than that parent's configured forwarding window.

## Persistence

Parent products use separate stores:

- `SecurityStateJournal` for network keys, outgoing counter reservations, and
  incoming APS replay floors (incoming NWK floors are RAM-only);
- `ChildTableJournal` for child identity/configuration snapshots.
- an `ApsTableStore` for network-bound bindings, groups, and application link
  keys when the product selects `PersistentApsTables<A>`.

`application-link-key-installation` is an optional product capability.
`NoApsTables` keeps it disabled. With the feature and persistent APS tables,
receipt commits the APS snapshot before the APS replay floor and releases any
compatibility acknowledgement for a legacy incoming AR=1 command only after
both commits. Normal security commands use AR=0, with no APS retransmission.
This ordering makes repeated delivery safe on either side of a reboot without
resetting an already stored key's counters.

An authoritative Coordinator adds `TrustCenterDeviceJournal` for its device
and link-key table, APS counter reservations, Remove-Device/application-key
transactions, and Network-Key rotation progress. Rotation key material remains
in `SecurityStateJournal`; the two journals use an explicit checkpoint order
so no reboot can advertise a key that was never durably staged or clear a
transaction before local activation is durable.

Repeated `Update-Device(DeviceLeft)` for an unknown or already-revoked peer
is idempotent. A denied secured rejoin uses a separate durable removal intent,
not an admitted device or fabricated link-key entry. The intent survives a
restart until local parent-command submission/removal and replay retirement
finish. This send bookkeeping is not evidence of remote removal or APS ACK.
Protocol rejection is not a fatal error; storage and capacity errors still
propagate instead of acknowledging an uncommitted transaction.

The child record is bound to the extended PAN ID. It never stores security
counters. Factory reset clears both stores in the correct order before
recommissioning.

Child-journal version 5 records the complete parent-side NWK lifecycle:
pending Trust Center Remove-Device, selected conflict-reassignment address,
pending DeviceLeft notification, and a remove-children Leave cascade. A
sleepy child's Leave remains indirect until its MAC transmission succeeds; a
remote `Update-Device(DeviceLeft)` remains durable until successful lower-layer
submission and its journal completion, without waiting for APS ACK. Neither
enqueue nor submission proves TC processing. Failed completion writes retry
without another submission within that boot; reboot may repeat the durable
intent. The parent does not begin its own Leave/Rejoin until every child
removal and local-send completion is checkpointed.

The partitions are a product decision; the PMG24 network co-processor keeps
its journals at the top of flash (see
[NV Storage](nv-storage.md#product-partitions)).

Incoming NWK replay floors are RAM-only (see
[NV Storage](nv-storage.md#incoming-nwk-replay-floors-are-ram-only)), so
relayed and neighbour traffic does not write the journal; only APS-secured
frames append replay records. When the 64-entry router replay table is full,
a router evicts only a floor whose sender has been silent for the stale
timeout (default one hour, `security::Context::set_replay_stale_timeout_secs`) and
is neither its parent nor a child; otherwise the new sender is refused and
counted in `replay_table_full`.

The legacy 4 KiB-per-sector journal geometry is not a production Coordinator
default. With the full router replay table it leaves only 12 append commits
after a rollover snapshot. A Coordinator or busy parent product must provision
larger logical sectors (for example 16 KiB each), assert the resulting
`FULL_TABLE_APPEND_CAPACITY`, and qualify erase endurance under expected
traffic.

## Shared protocol behavior

The typed application wraps the same runtime/NWK implementation for:

- routing and route discovery;
- Link Status and neighbor aging;
- R22 many-to-one/source routing;
- address/PAN conflict handling;
- secured APS/NWK forwarding;
- parent command servicing and child timeout only for the parent role.

Host/runtime tests cover role splitting and protocol vectors. Timing-sensitive
forwarding, child admission, indirect delivery, and multi-router behavior
still require independent packet captures and HIL.

## Coordinator policies (`adaptive-policy`)

The `adaptive-policy` features of `zigbee-nwk` and `zigbee-aps` (off by
default; the PMG24 coordinator NCP enables them) change *when* and *whether*
the coordinator sends a frame, never a frame's contents, so every device that
works without them works with them. Each is within Zigbee PRO R22/R23.

| policy | what changed | why |
|---|---|---|
| APS ACK wait | Unchanged: every destination waits `apscAckWaitDuration` (1.5 s) before a retry, sleepy children and extended-timeout sends that plus their indirect hold (`adaptive-indirect`). Three retries; an exhausted one counts towards the next early many-to-one Route Request. | R22 §2.2.8.4.4 retransmits only once no ACK arrived within `apscAckWaitDuration`; an earlier retry would leave Zigbee PRO, and bellows times sleepy end devices behind other routers like routers. |
| many-to-one Route Requests | `start_concentrator_with_policy` honours all of EZSP `setConcentrator`: a request every `maxTime`, an earlier one once `routeErrorThreshold` route errors (Network Status, failed source-routed hops) or `deliveryFailureThreshold` exhausted APS retries were counted, never within `minTime` of the last, and not while Route Records from the last request still arrive (2 s quiet). | The stack used to send only every `maxTime` (bellows: 60 s) and kept no thresholds, so a broken route stayed broken for up to a minute. The Route Record gate keeps a large network, whose records take longer, from being asked again while it is still answering. |
| source routes | A source route failure reported by relay R about D drops D's route, as without the policy, and marks the link R → next hop towards D. A second failure over the same link within 30 s invalidates every stored source route (and its routing entry) that uses it. | Every other route over a broken link would fail at the same relay, costing APS retries and another Network Status each; one transient failure at a busy relay must not start one route discovery per destination behind it. |
| host broadcasts | `NwkLayer::admit_host_broadcast` refuses a broadcast or groupcast the host originates only while the broadcast transactions the coordinator keeps — the relayed ones in its broadcast transaction table and the host's own of the last 9 s (`nwkNetworkBroadcastDeliveryTime`) — reach EZSP `CONFIG_NEW_BROADCAST_ENTRY_THRESHOLD` (default: table size less 4, 28 with `ncp-capacity`; at least the table size never refuses). The NCP answers a refusal with `ZIGBEE_MAX_MESSAGE_LIMIT_REACHED`. The stack's own broadcasts are not refused. | `EmberZNet` reserves `BROADCAST_TABLE_SIZE - NEW_BROADCAST_ENTRY_THRESHOLD` of its 15-entry table for relaying and refuses local broadcasts beyond the threshold; the default here admits a larger burst than a whole `EmberZNet` table. |
| indirect queue | A sleepy child's data takes any free slot while it holds less than a quarter of the queue; beyond that, while the parent has other sleepy children, only while a quarter stays free (an only sleepy child may fill the queue). Frames the parent owes the child itself (key, Leave, Rejoin Response) are never held back. Poll handling and the R22 keepalive are unchanged. A frame's lifetime runs on the MAC's clock from its queueing; it leaves at the first one-second maintenance pass at or after it. The base lifetime is 7.68 s (`macTransactionPersistenceTime` 0x01F4) and the application sets it from 1 ms to 30 s with `NwkLayer::set_indirect_transmission_timeout_ms` (an NCP host's `INDIRECT_TRANSMISSION_TIMEOUT`), which sets the MAC's `macTransactionPersistenceTime` for its own Association Responses as well; `adaptive-indirect` holds a slower poller's frames longer, never shorter than the base. | One child that stopped polling, or a host burst to one sensor, can no longer take the slots every other child needs. |

Channel changes stay with the host. The stack never moves the network or
schedules a move on its own (a test guards this): zigpy compares the
coordinator's channel with its last backup at every start and refuses to run
on a mismatch (`NetworkSettingsInconsistent`), and it moves channels itself
(`move_network_to_channel`: Mgmt_NWK_Update_req broadcasts, then the
coordinator, then a new backup). Transmission and CCA failures are therefore
not turned into channel changes, and no new report was added: nothing in
bellows or ZHA acts on interference counters.

## Validation status

| product | validation |
|---|---|
| EFR32MG24 parent router | joined an EmberZNet network, passed the interview and resumed after a reset on BRD4187A and EK2703A (see the [EFR32MG24 guide](../platform-guides/efr32.md)); first-attempt child join/interview open |
| coordinator | finite formation/restart host-tested; on hardware only through the PMG24 network co-processor, whose evidence is kept in `kufuchs1/pmg24_rust` |

The validation records of upstream's nRF52 and TLSR8258 products are in the
history at `09c8223`.

Do not call a non-parent backend a router, and do not call a host-tested
coordinator hardware-supported.
