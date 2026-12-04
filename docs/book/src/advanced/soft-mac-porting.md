# Porting a Radio Backend to `SoftMacCore`

Every MLME/MCPS procedure lives once, in
[`zigbee_mac::SoftMacCore`](https://github.com/kufuchs1/zigbee-rs/blob/main/zigbee-mac/src/soft_mac.rs):

- active, passive and ED scan;
- association, including direct and indirect responses;
- disassociation;
- polling;
- unslotted CSMA-CA, ACK wait and retries;
- the retained-RX queue;
- for routers, association responses, beacon and orphan responses, and
  indirect Frame Pending.

Frames are built and parsed only by `zigbee_mac::frames`. A backend provides
two things:

- a thin `RadioPhy`, which drives the radio hardware;
- `PlatformServices`, which supplies a monotonic clock, delays and entropy.

```text
zigbee-runtime (MacDriver / ParentMacDriver)
        │
SoftMacCore<P, R = EndDevice, const RX = 4>
        │   scan · association · poll · CSMA-CA · ACK wait · retries · queues
        │
P: RadioPhy + PlatformServices      ← the only per-chip code
```

Production status:

| Backend | Uses `SoftMacCore` | Validation |
|---|---|---|
| EFR32MG24 | yes, `efr32s2::SoftMac` = `SoftMacCore<efr32s2::Phy>`; parent `efr32s2::RouterMac` = `SoftMacCore<efr32s2::Phy, Parent<8, 8, 0>, 8>` (HAL `isr-ack`: the FRC RX-done interrupt sends the Imm-Ack with Frame Pending from the HAL source-match table; single-attempt CCA + TX + ACK wait, `type Tx = AckWaitTx`) | router joined an EmberZNet network, passed the interview and resumed after a reset on BRD4187A and EK2703A; the PMG24 network co-processor (`kufuchs1/pmg24_rust`) runs `RouterMac` as coordinator. See the [EFR32MG24 guide](../platform-guides/efr32.md) |
| mock | `mock::Mac` (own `MacDriver`) | host tests only |

The backends of the removed chips, and their porting records, are listed
with their paths at `09c8223` in `docs/PORTING.md`. The EFR32MG24 parent's
`PENDING` capacity is 0: the HAL's ISR ACK path owns the Frame Pending
source-match table, which the core arms through
`RadioPhy::set_ack_frame_pending` because `hardware_auto_ack` is set.

## What the PHY must implement

`RadioPhy` (`zigbee-mac/src/phy.rs`) has these required items:

| item | contract |
|---|---|
| `type Tx` | The transmit offload level: `SoftwareTx`, `AckWaitTx` or `FullTx` (see below). |
| `capabilities()` | Reports `hardware_auto_ack`, `hardware_address_filter` and the TX power range. |
| `try_transmit(frame)` | One CCA, then transmit. The PHY appends the FCS. A busy CCA returns `PhyError::ChannelBusy`. Never retry inside the PHY. |
| `send_ack(seq, fp)` | Immediate ACK, used only as a fallback when `hardware_auto_ack == false`. |
| `receive(timeout_us, frame)` | Write one FCS-valid frame, without its FCS, into `frame` and return `Ok(true)`, or return `Ok(false)` on timeout. Dropping the future must leave the radio usable. |
| `set_channel`, `set_tx_power`, `energy_detect` | Synchronous configuration. ED uses the 0–255 IEEE scale. |
| `set_address_filter(Option<…>)` | `None` means promiscuous mode, used during a scan. |

`PlatformServices` adds:

- `monotonic_micros()`;
- `delay_micros()`, which must be a real timer and never a busy loop that
  never yields;
- `fill_random()`;
- through `zigbee_crypto::ForwardAesProvider`, the AES backend.

`receive` gets the retained-RX queue's free slot as `frame: &mut PhyRxFrame`.
Fill it in place: `frame.set(bytes, lqi)` copies a frame (and leaves `frame`
unchanged when it is too long); a driver that reads its RX FIFO directly can
write `frame.buffer_mut()` and then call `frame.set_len(len, lqi)`. Don't
build a `PhyRxFrame` on the stack and return it: before this API, every
received frame was moved through the PHY future, `listen` and `accept`, and
these 127-byte copies made `listen` the largest MAC stack frame on every
target (736–1,480 B on upstream's chips). `PhyRxFrame` is
`Copy`, so a PHY that parks frames can still hand them over with
`*frame = parked`. Lab binaries that call a driver outside the core can start
from `PhyRxFrame::EMPTY`.

Construct the MAC with one of these:

```rust,ignore
let mac: SoftMacCore<MyPhy> = SoftMacCore::new(phy, MacPib::new(eui64, dsn, bsn))?;
// Explicit role and retained-RX depth:
let mac = SoftMacCore::<MyPhy, EndDevice, 8>::new_custom(phy, pib)?;
let router = SoftMacCore::<MyPhy, Parent<8, 8, 8>, 8>::new_custom(phy, pib)?;
```

`RX`, the retained-RX depth, must be 1..=255 (a compile-time assertion).
Each slot costs 127 B in the MAC struct.

Keep the constructor `#[inline(never)]` if the composition root stores the
MAC in an Embassy task future (see `efr32s2::Phy::into_soft_mac`). Otherwise
the main task's stack frame grows by the size of the core.
Even then, the constructor's `Result`, the unwrapped MAC and the
`ZigbeeDevice` builder are temporaries in the async `main` poll frame, which
stays live under every later call. Build the MAC and the device in a
non-inlined `build_device` function that returns the `ZigbeeDevice` (about
1 KB of `stack` per image on upstream's chips). Prefer
`builder::Device::build_into(slot)` inside that function: `build()` returns the
device by value through a device-sized assembly frame (24 KB on one upstream
image). The slot can be a `StaticCell` or a `MaybeUninit` local of the task
future, which adds no static RAM when the future already holds the device.
The same applies to a large product profile: build it in a non-inlined
helper into a future-local slot.

## Optional capabilities

Every option is the `Tx` marker type, an associated constant or a provided
method with a default. None of them uses runtime flags or `dyn`. Only the
selected transmit path is compiled, and the futures have exactly the size
that path needs.

| `type Tx =` | the PHY implements | the core keeps |
|---|---|---|
| `zigbee_mac::SoftwareTx` | `try_transmit` (one CCA + TX) and `send_ack` | CSMA-CA, ACK wait, retries |
| `zigbee_mac::AckWaitTx` | `try_transmit_acknowledged(frame)`: one CCA + TX + Imm-Ack wait in the ISR or radio core. Returns `Ok(Some(ack))`, `Ok(None)` when no ACK arrived, or `ChannelBusy`. Used by the EFR32MG24. | CSMA-CA backoffs, retries |
| `zigbee_mac::FullTx` | `transmit_offloaded(frame, ack_requested, TxParams)`: the complete CSMA-CA, ACK wait and retry sequence. `TxParams` carries `macMaxCSMABackoffs`, `macMinBE`, `macMaxBE` and `macMaxFrameRetries`. Used by none of the kept backends (upstream: TLSR8258). | nothing |

The unused methods keep their `Unsupported` defaults.

| item | default | use it when |
|---|---|---|
| `const POLL_RESPONSE_WAIT_US` | 30 ms | How long to wait for indirect data after an ACK with FP=1. |
| `fn poll_response_wait_us(&self)` | `POLL_RESPONSE_WAIT_US` | Runtime override of the data-poll window only (association keeps the constant), for a product that configures it; 802.15.4 macMaxFrameTotalWaitTime is 1986 symbols = 31.8 ms. |
| `const POLL_EXTENDED_FALLBACK` | `false` | Retry an empty short-source poll once with the EUI-64. EmberZNet parents queue a Rejoin Response or Transport-Key by EUI-64. Only join and rejoin polls (`mlme_poll`, `mlme_poll_timeout`) do this; the joined device's steady-state poll (`mlme_poll_joined`) sends one short-source Data Request. |
| `const DEFAULT_TX_POWER_DBM` | `0` | The `phyTransmitPower` that a default-PIB MLME-RESET restores. `efr32s2::Phy<D>` takes it from its `DEFAULT_TX_DBM` parameter. Otherwise NWK's cold-start reset drops the radio to 0 dBm. |
| `set_ack_frame_pending(src, on)` / `clear_ack_frame_pending()` | `Unsupported` / no-op | A parent with `hardware_auto_ack` must arm FP in the hardware or ISR source-match table. |
| `const POLL_ACK_REPORT` | `PollAckReport::Unknown` | How exactly a `hardware_auto_ack` parent's `PhyRxFrame::acked_without_frame_pending` marks report each poll's ACK decision to the host (`MlmeDataRequestIndication::ack_frame_pending`, ZRHP `EVT_CHILD_POLL`): `Exact` (marked FP = 0, unmarked FP = 1, a poll whose decision was lost is dropped), `MarkedClear` (only a mark is a value) or `Unknown`. A mark that can be wrong, even in a race, means `Unknown`. The marks drive the NWK hold whatever the level; the software ACK path always knows its decision. Per parent: the table below. |
| `sleep()` / `wake()` | `Ok(())` | Radio power-down between polls. `SoftMacCore::wake` re-applies channel, power and filter. |
| `set_rx_on_when_idle(on)` | no-op | The radio keeps its receiver (or receive IRQ path) armed between operations. Called on `macRxOnWhenIdle` changes and on full reconfiguration after wake. A radio with an IRQ-driven RX/ACK path can switch it here. |

The core selects the transmit path through the sealed `TxOffload` trait
implemented by the three marker types. Do not write
`if P::CONST { a.await } else { b.await }` in the core: coroutine layout is
computed before monomorphisation, so both await states, and the code for
both paths, would stay in every future of every image.

*API change:* `type Tx` replaces the former `const TX_OFFLOAD: TxOffload`
enum (`None` / `AckWait` / `Full` become `SoftwareTx` / `AckWaitTx` /
`FullTx`). It is a required item because stable Rust has no associated-type
defaults; existing PHYs add one line, e.g. `type Tx = zigbee_mac::SoftwareTx;`.

### ACK generation

The 192 µs turnaround cannot be met from task context on several chips (one
upstream chip measured 260–450 µs). A chip that can acknowledge in hardware or in an ISR
must do it there and report `hardware_auto_ack = true`. The core then never
calls `send_ack`, and a parent arms Frame Pending through
`set_ack_frame_pending`.

The task-context `send_ack` exists only for radios without any such path.
The EFR32MG24 HAL acknowledges in the FRC RX-done interrupt (feature
`isr-ack`); an ISR that runs too late must abandon the ACK rather than send
it after the turnaround.

A busy `send_ack` is not fatal. The originator simply retransmits.

### Received-frame rules

Every receive window (ACK wait, poll response, association response,
post-association capture, data indication, command events, beacon
collection) is the one `SoftMacCore::listen` loop. Each received frame is
classified synchronously by `accept` the moment it is received:

- During a scan only beacons are used; nothing is retained or acknowledged.
- An Imm-Ack ends the window only when it matches the awaited sequence.
- A data frame or MAC command addressed exactly to us with the ACK-request
  bit gets one software ACK, in every window, unless the PHY reports
  `hardware_auto_ack`. Frames taken later from the retained-RX queue are
  never acknowledged again.
- Retained: data frames to an accepted destination (pending RX), MAC
  commands on a parent (command queue), and Association Responses addressed
  to us. Malformed frames, frames for other destinations, beacons outside a
  scan and MAC commands on an end device are dropped.
- A poll response from our parent is put at the front of pending RX.
- Frames are received straight into pending RX's free slot, so a full
  pending RX evicts its oldest frame when the next frame is *received*,
  whether or not that frame is then retained. Taking a retained Association
  Response leaves the other frames in order.
- One window handles at most 256 frames, so a PHY whose clock stalls cannot
  keep the MAC spinning.

No future or stack frame holds a received frame by value; only the software
ACK (sequence and Frame Pending bit) survives the `send_ack` await. Keep it
that way when changing the core: a `PhyRxFrame` (127 B) moved into a nested
future is duplicated in every enclosing future, i.e. on every NWK/APS/ZDO
caller's stack. For the same reason, MAC procedures that take a request or
frame by value, the `TxOffload` hooks and `csma` are written as
`fn … -> impl Future { async move { … } }` rather than `async fn` (an
`async fn` stores its arguments twice). `SoftwareTx` is the exception: its
`async fn` form inlined better into an upstream main task.

## Router / parent role

`SoftMacCore<P, Parent<EVENTS, ASSOC, PENDING>, RX>` implements
`ParentMacDriver`:

| primitive | behaviour |
|---|---|
| `mlme_start` | Uses the shared `validate_router_start`; only non-beacon router starts are accepted. Sets channel, PAN ID and `macRxOnWhenIdle`. |
| `mlme_associate_response` | Indirect transaction keyed by the child's EUI-64, kept for `macTransactionPersistenceTime`. It is delivered, acknowledged, when the child sends an extended-source Data Request. A failed attempt stays queued until it expires. |
| `mac_command_event[_timeout]` | Beacon Request, Association Request, Data Request and Orphan Notification, parsed strictly by `frames::parse_parent_command`. Also reports `AssociationResponseDelivery` (`Ok`, a failure, or `TransactionExpired`). Data frames heard meanwhile are retained for `mcps_data_indication`. |
| `set_indirect_data_pending` | With `hardware_auto_ack`, sets the hardware table; otherwise sets a software table of `PENDING` entries that feeds the `send_ack` FP bit. |
| `mlme_beacon_response` / `mlme_orphan_response` / `mcps_indirect_data` | Built with the shared builders. |

The parent code lives in `soft_mac/parent.rs` and is reachable only through
`Parent`. `EndDevice` is a zero-sized type, and every shared receive path
tests the constant `R::PARENT`. A Sleepy End Device image therefore contains
no parent parser, queues or frame-pending code. CI greps for router and parent
symbols in sensor images.

### Frame Pending: choose one owner

A polling child learns from the Frame Pending (FP) bit of the Imm-Ack to its
Data Request whether to keep its receiver on. Exactly one component may decide
that bit:

| ACK path | `hardware_auto_ack` | FP source | `PENDING` |
|---|---|---|---|
| Hardware or ISR auto-ACK (the EFR32MG24 with `isr-ack`) | `true` | HAL source-match table, armed through `RadioPhy::set_ack_frame_pending` | `0` |
| Radio auto-ACK, FP decided in an RX-done hook | `true` | `zigbee_mac::ack_pending` table, consulted by the hook before the ACK goes out, armed through `RadioPhy::set_ack_frame_pending` | `0` |
| Task-context software ACK | `false` | core `PENDING` table; the core passes FP to `send_ack` | ≥ the child count |

Never let both decide. In the task-context design, the HAL must not
acknowledge on its own, so its ACK filter stays empty. Otherwise the HAL's
ACK, with FP clear, races the core's ACK.

Prefer the HAL/ISR design. A task-context ACK is only on time while the core
is idle in `receive`: during software AES-CCM*, logging or NWK delays the
next frame ages past the 864 µs macAckWaitDuration, and the PHY must drop it
unacknowledged so the sender retries. The first EFR32 Series 2 router used
this design and dropped 123 of 281 acknowledgeable frames with one polling
child in 16 minutes. Its replacement, the `FRC` RX-done interrupt in
`efr32s2-hal/src/radio/isr_ack.rs`, is a portable pattern for radios
without a hardware ACK engine:

- the interrupt reads only the MHR, filters PAN ID and destination, and
  starts a precomputed ACK at once;
- FP = 1 only for a MAC Data Request whose source is in the table; data
  frames are ACKed with FP = 0;
- a Data Request ACKed with FP = 0 is queued with that fact and delivered
  as `PhyRxFrame::acked_without_frame_pending`: the child stopped
  listening, so the stack does not answer that poll with a frame it queued
  after the ACK. Keep the decision with the frame (a record flag, or a
  reception-order log such as `ack_pending::PollAckLog` when the interrupt
  cannot mark the frame), never in a per-child table, which fills up with
  sleepy children that never get data. Which parent PHYs report it is
  listed below;
- it drops frames it could not ACK in time, plus ACKs and foreign frames,
  and copies the frames it keeps into a software queue, so the hardware RX
  buffer is empty after every interrupt, even while the task is blocked in
  NWK delays;
- task-side radio operations mask the interrupt, and `receive` pops only
  from that queue, so the ACK decision always comes before delivery.

#### Which parent PHYs report the per-poll FP = 0 decision

A parent PHY whose hardware or interrupt ACKs polls must report, with each
dequeued Data Request, whether that ACK carried FP = 0. Without it a frame
queued between the ACK and the dequeue is sent to a child that already
turned its receiver off: its radio may even acknowledge it, so the NWK
counts it delivered while the child's stack drops it. Software-ACK parents
need nothing: the core records the FP bit it passes to `send_ack`. Every
record below is the decision written into the ACK, kept with the frame
(even when that ACK was then abandoned as late, as on the software path);
nothing is kept per child.

| Parent PHY | Source of truth | Where the decision travels | Residual race | `POLL_ACK_REPORT` | Validation |
|---|---|---|---|---|---|
| EFR32 Series 2 (`efr32s2-hal` `isr-ack`) | FP bit the FRC interrupt writes into its ACK | bit 7 of the RX queue record's length byte | none | `Exact` | host-tested; the stale-poll fix is HIL-proven on a Dongle Max (#23) |
| A radio whose interrupt cannot mark the frame | FP returned by an RX-done hook | `ack_pending::PollAckLog` (source, sequence, FP) in reception order, taken when the poll is dequeued | none: a poll whose entry was overwritten, or whose retransmission was acknowledged the other way, is dropped like a poll the receive queue dropped | `Exact` | host-tested |
| A radio without a Frame Pending table | every Imm-Ack has FP = 0 | — | — | `Unknown` (never marked) | `set_ack_frame_pending` returns `Unsupported`, so arming indirect data and Association Responses fails explicitly: such a parent cannot serve sleepy children |

The per-chip rows of the removed parents (ESP32, CC26x2, nRF52, TLSR8258,
BL702, EFR32 Series 1, PHY6222, CC2340) are in the history at `09c8223`.

### Role template

Upstream gave each board one example crate with a bin per role and a
product crate with the identity, policy, flash layout and per-role
journals (history at `09c8223`). This repository builds no image; the PMG24
board, product and network co-processor image are in `kufuchs1/pmg24_rust`.
Rules that make a composition safe:

- **MAC type per role.** An end-device image uses the end-device MAC type,
  for example `SoftMacCore<Phy, EndDevice>`. A router uses the parent-role
  alias, for example `efr32s2::RouterMac = SoftMacCore<Phy, Parent<8, 8,
  0>, 8>` (PENDING = 0 because the HAL owns Frame Pending). Only the router
  enables `zigbee-runtime/router` and `router-app/router`.
- **Role tag in the security journal.** Each role image writes its own
  tag: ROUTER `0x5201`, END_DEVICE `0x5202`, SED `0x5203`. When the role
  changes across a reflash, the image keeps the frame-counter limits, clears
  the commissioned network state and joins again, so it never reuses a
  counter. A tagged image treats an untagged (legacy) record as a foreign
  role.
- **Flash layout.** The product linker script owns the partitions. They are
  sector-size generic, from `flash::Partition` and the `zigbee_runtime`
  journals, and reserved in every role's linker script, so changing role
  never moves the security journal.
- **RAM.** A router holds `ZigbeeDevice<_, Router>` (about 19.8 KB on Cortex-M
  with the default tables) plus the main-task future. Put a linker `ASSERT`
  on the stack floor. If the router does not fit, let the link fail; do not
  quietly shrink the tables.
- **Identity-only profiles.** A board without sensors (e.g. a USB stick) uses
  the identity-only profile of `router-app`: Basic and Identify. Add
  measured clusters only when the board has the hardware.

## Measuring the footprint

Upstream measured every image with `tools/mac-footprint.py` (history at
`09c8223`): no `flash`, `data`, `bss`, task-pool, static `stack` or deepest
MAC call chain growth against the parent commit. Without it:

- `llvm-size` and `nm --size-sort` diffs show which sections and symbols
  grew;
- `cargo rustc --release -- -Zprint-type-sizes` shows future sizes.

## Acceptance criteria for a migrated backend

1. The backend contains no MLME/MCPS logic and no copies of `frames.rs`
   helpers. It contains only `RadioPhy`, `PlatformServices`, hardware
   bring-up and any chip-specific ISR ACK path.
2. Every image of the platform keeps its size against the parent commit:
   no flash, `.data`, `.bss`, task-pool or stack growth unless approved.
   Report exact deltas.
3. The image's stack and layout gates stay intact (for the PMG24,
   `tools/mkimage.sh` and `verify-layout` in `kufuchs1/pmg24_rust`).
4. Add host tests with a mock PHY for any new capability the backend
   relies on (see the `soft_mac.rs` tests for the `TestPhy` pattern).
5. Pass `cargo fmt --check`, workspace clippy and tests (`ci/check.sh`),
   and build the image against the current heads of its dependencies
   (`cargo update` first).
6. Hardware: commissioning, interview, reporting, rejoin and polling on the
   real board, with ACK timing confirmed by an independent sniffer for any
   new ACK path. Until that has run, report the backend as build-validated
   only.

## Known gaps in the shared core

- **Orphan scan.** `MlmeScanRequest { scan_type: Orphan }` returns
  `Unsupported` on end devices. The builders and parsers exist in
  `frames.rs`.
- **Hard-bounded poll.** `mlme_poll_timeout` (`SoftMacCore::poll_within`)
  checks the deadline after each Data Request and cuts the poll-response
  window at it (`poll_response_wait_us().min(remaining)`). A frame that
  arrives later is not consumed: it stays in pending RX or with the radio
  for the next receive, because a radio that acknowledges in hardware or in
  its ISR has already acknowledged it. The Data Request transmit itself
  (CSMA-CA, ACK wait, retries) is not cancelled, so a poll can overrun the
  deadline by at most one bounded transmit. A late frame the EFR32MG24's
  FRC interrupt has already acknowledged stays in the HAL's RX queue for the
  next `receive`.
- **Per-backend diagnostics counters.** The EFR32MG24 backend only logs the
  last hardware error with the RAC state and synth diagnostics
  (`efr32s2::Phy::last_error`); the core exposes only
  `dropped_command_events()`, the command-queue overflow.
- **Hardware security offload** is not modelled. Every backend uses software
  CCM* over the AES provider.
