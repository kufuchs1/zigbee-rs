# Architecture

The final application model separates portable behavior from the mechanisms
and policy that vary by chip, board, and product.

## Layer ownership

```text
application/profile  device behavior, clusters, measurement mapping
        ↓
product              identity, layout, persistence, bootloader/OTA
        ↓
board                physical wiring and fitted hardware
        ↓
platform/chip HAL    clocks, GPIO, buses, timers, flash, radio
```

The image's `main.rs` is the composition root that constructs and connects
all four layers; it is not another owner of protocol behavior.

| layer | owns | must not own |
|---|---|---|
| chip HAL / MAC | clocks, GPIO, buses, timers, flash controller, radio, AES mechanism, `MacDriver` | product identity, clusters, battery chemistry, partition policy |
| board | pins, buses, LEDs, buttons, sensors, physical flash devices, exclusive resources | Zigbee runtime, endpoint behavior, product storage policy |
| product | manufacturer/model, concrete profile selection, battery mapping, wait policy, linker map, persistence partitions, OTA/bootloader policy | endpoint/cluster implementation, generic chip mechanisms, or hidden board discovery |
| application/profile | device behavior, endpoint declarations, cluster composition, reporting defaults, measurements-to-ZCL mapping | platform startup, product layout, and physical pin acquisition |
| composition root | startup, concrete resource construction, executor/event loop | duplicated BDB/ZCL/ZDO/APS/NWK/MAC state machines |

The protocol path remains shared:

```text
application profile
        |
zigbee-runtime::node::Node
        |
BDB -> ZCL/ZDO -> APS -> NWK -> MAC
        |
platform radio backend
```

## Sleepy sensor frontend (removed)

The sleepy sensor application (`apps/sensor-sed`), its End Device products
and the sleepy End Device features were removed with the other chips and
apps; this repository keeps only `apps/router`. They are listed with their
paths in `docs/PORTING.md` (backends at `09c8223`, stack features at
`8b75a517`).

## Router and coordinator frontends

`apps/router` exposes six public always-on frontends:

| frontend | runtime role | child lifecycle | startup path |
|---|---|---|---|
| `AlwaysOnEndDeviceApp` | `EndDevice` | none | network steering/resume |
| `RelayRouterApp` | `RelayRouter` | `NoChildren` | network steering/resume |
| `ParentRouterApp` | `Router` | `PersistentChildren` | network steering/resume |
| `DistributedRouterApp` | `Router` | `PersistentChildren` | distributed formation/persisted-PAN restart |
| `CoordinatorApp` | `Router` | `PersistentChildren` | formation or persisted-PAN restart |
| `TrustCenterCoordinatorApp` | `Router` | `PersistentChildren` plus durable TC devices | centralized formation/restart and TC transaction recovery |

```rust,ignore
let mut relay = RelayRouterApp::new(
    node::Node::new(&mut device, &mut security_store, &mut profile),
    NoChildren,
    &product::policy::ROUTER_POLICY,
    RouterParts::new(status, supervisor, diagnostics),
)?;

relay.initialize().await?;
let events = relay.step().await?;
```

`AlwaysOnEndDeviceApp` requires only `MacDriver`. Every routing frontend
(`RelayRouterApp`, `ParentRouterApp`, `DistributedRouterApp`, and
`CoordinatorApp`, including its `TrustCenterCoordinatorApp` wrapper) requires
the `router` feature and `ParentMacDriver`.
This makes unsupported parent/coordinator operations unconstructible rather
than success-shaped no-ops.

`AlwaysOnEndDeviceApp` accepts only a `node::Node<..., EndDevice>` built with
`power::Mode::AlwaysOn`; it verifies `DeviceType::EndDevice` and
`macRxOnWhenIdle`. It owns steering, rejoin, reset, bounded receive/tick, and
security checkpoints, but compiles out routing and child lifecycle.

```rust,ignore
let mut plug = AlwaysOnEndDeviceApp::new(
    node::Node::new(&mut device, &mut security_store, &mut profile),
    &product::policy::ALWAYS_ON_END_DEVICE_POLICY,
    RouterParts::new(status, supervisor, diagnostics),
)?;

plug.initialize().await?;
loop {
    let events = plug.step().await?;
    // Synchronize fitted relay hardware from profile state here.
}
```

`ParentMacDriver` is implemented by the shared
`SoftMacCore<P, Parent<..>>` role (the EFR32MG24 `RouterMac`) and by
host-only `mock::Mac`. The parent role advertises coordinator capability only
with the `zigbee-mac` feature `pan-coordinator`; the PMG24 network
co-processor (`kufuchs1/pmg24_rust`) enables it and composes
`TrustCenterCoordinatorApp`.

## Orthogonal compile-time capacities

Role, commissioning procedure, and fixed product capacity are separate:

- `centralized-tclk` and `distributed-security` select the joining
  procedures, independently of the role;
- `application-link-key-installation` is a product opt-in that additionally
  requires durable APS-table storage;
- `ncp-capacity` / `ncp-capacity-compact` size the tables of a coordinator
  network co-processor without changing protocol behavior.

All six frontends expose finite `initialize()` and `step()` operations and
the infinite `run()` wrapper. `StepEvents` returns the bounded incoming/tick
events so a product such as a relay plug can synchronize fitted hardware after
the shared profile handles a command.

Router-app initialization becomes complete only after startup and auxiliary
store restoration succeed. A transient initialization error may be retried
with `initialize()`; `step()` returns `NotInitialized` until then. If a later
join/rejoin activation fails while restoring child/APS state or replay floors,
the next step retries that activation barrier before receiving, ticking, or
writing live tables. An unread durable snapshot is never replaced by the empty
live tables left by a failed restore. `run()` retains its fatal-reset policy
for lifecycle errors.

## Why there is no devicetree, Kconfig, or god trait

Rust types already encode the selected resources:

- the board constructor consumes concrete pin/peripheral tokens;
- the product type fixes identity, profile, policy, partitions, and linker
  map;
- the application parts list every capability;
- the role frontend fixes startup and parent capability;
- Cargo features select real image alternatives, not runtime discovery.

A broad `Platform` trait would hide ownership, force unrelated peripherals
into one implementation, and make mutually exclusive resources harder to
prove. Narrow traits keep LED, wake, sensor, flash, OTA, and reset choices
independent and let dead-code elimination remove unused paths.

The embedded application path has no allocator and public composition has no
trait objects. Concrete generic types monomorphize.

## Porting recipe

For the same product behavior on a new MCU:

1. Implement the chip's clock/timer/radio/flash primitives and a thin
   `RadioPhy` for the shared `SoftMacCore`, which then provides `MacDriver`
   (see [Porting a Radio to SoftMacCore](../advanced/soft-mac-porting.md)).
2. Add a board crate that maps fitted hardware and returns exclusive typed
   resources.
3. Add a product crate for identity, profile, battery conversion, policy,
   persistence partitions, linker layout, and OTA choice.
4. Fill the router application's `RouterParts`.
5. Compose them in `main.rs`; do not copy the application state machine.
6. Advance through startup, raw 802.15.4, scan, association, Zigbee security,
   interview/reporting, reset/rejoin, power, and OTA gates.

Only the board/platform adapters and product selections should change. The
profile, shared application, `node::Node`, and protocol crates stay the same.
