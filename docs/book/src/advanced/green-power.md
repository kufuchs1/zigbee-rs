# Zigbee Green Power (design draft)

> **Status in this repository.** Green Power is used by one product: the
> PMG24 network co-processor (`kufuchs1/pmg24_rust`), which builds the
> combo (Proxy Basic plus sink) with the opt-in sink extensions below and
> leaves sink authority to the EmberZNet host protocol. Upstream's GPD
> application, its GPD products, the bidirectional commissioning
> (TempMaster and timed TX), the full proxy, the translation parts and every
> router image that carried GP were removed (chips at `09c8223`, stack
> features at `8b75a517`; see `docs/PORTING.md`). This page keeps the design
> of what remains. Upstream's full draft, with its size measurements and
> hardware lab results on the removed chips, is in the history:
> `git show 09c8223:docs/book/src/advanced/green-power.md`. Spec references are to GP 1.0a (docs-09-5499-26) and GP 1.1 where
> noted.

## 0. Implementation status

| Piece | State | Validation |
|---|---|---|
| `zigbee-gp` (`proxy`): GPDF codec, GP CCM\* security, duplicate filter, Proxy Table, Pairing / Proxy Commissioning Mode / Response / Proxy Table Request, Notification and Commissioning Notification codecs | implemented | host tests, zigpy byte patterns, corrected GP 1.0a security vectors |
| ZCL GP cluster IDs (`zigbee-zcl/green-power`) | fixed | host tests |
| MAC sequence number on `MacFrame` (`zigbee-mac/green-power`) | implemented | host tests |
| NWK/APS alias TX (`zigbee-nwk`/`zigbee-aps` `green-power`) | implemented | host tests |
| Runtime proxy (`zigbee-runtime/green-power`): protocol-3 demux, GPEP 242 dispatch, Device_annce hooks, `gp_poll` / `gp_next_wait_us`, clear on leave | implemented | end-to-end host test: sink Pairing → tunnelled Notification decrypted by a sink → replay dropped → reboot restore |
| `GpProxyJournal` (two sectors, 1024-byte slots, EPID-bound, CRC + commit marker) | implemented | host tests: rollover, interrupted write, CRC fallback, erased, generation exhaustion, bad geometry |
| `router-app/green-power`: product store (missing store is an error), restore after APS tables, persist when dirty, clear on reset / stale fresh join | implemented | lifecycle test |
| Combo / Sink (`zigbee-gp/sink`, `zigbee-runtime/green-power-sink`, `router-app/green-power-sink`) | implemented, opt-in (§3.7) | host tests |
| Sink extensions: GPD Channel Request (§3.9), InvolveTC (§3.10), GPD key provisioning (§3.11), Application Description (§3.12), Pairing Search (§3.13) | implemented, opt-in | host tests |
| Network co-processor glue (`zigbee-runtime/green-power-ncp`) | implemented | host tests in `kufuchs1/pmg24_rust` (`ncp-core`, `ezsp-ncp`) and its bellows end-to-end suite |

## 1. Target sink: what ZHA actually does (HA 2026.11)

The design targets what the sink actually does, not everything the spec
allows. Versions checked: HA 2026.11.0 (the user's instance), zigpy 2.4.1,
zha 2.4.3, zha-quirks 2.4.1, bellows 1.2.1. The code is in `zigpy/zgp/`
(manager, tunneling, crypto) and the zha `GreenPowerDevice`.

Only EZSP adapters work. bellows forwards raw GPDFs to zigpy; the PMG24
network co-processor speaks EZSP, so this applies to it.

**Commissioning**

- Opening permit-join broadcasts *GP Proxy Commissioning Mode* (0x02) to
  0xFFFD, endpoint 242, with these options:
  - enter;
  - commissioning window present (or exit only on explicit exit);
  - unicast-notifications = 0.
- The sink accepts commissioning in two ways:
  - a GPD Commissioning (0xE0) or Channel Request (0xE3) GPDF that the
    coordinator receives directly;
  - a *GP Commissioning Notification* (0x04) from a proxy.
- Only ApplicationID 0 (32-bit SrcID) is accepted. IEEE-addressed GPDs are
  dropped.
- Security:
  - levels 0, 2 and 3 are accepted;
  - level 1 is rejected;
  - a protected GPD must send its own key and outgoing frame counter. The key
    may be encrypted with the well-known TC-LK, and zigpy decrypts it;
  - zigpy never provisions keys.
- After acceptance zigpy subscribes the coordinator to group 0x0B84. For a
  new GPD it sends a Device_annce for the alias, then broadcasts a
  *GP Pairing* (0x01) with these settings:
  - add-sink;
  - CommunicationMode = **pre-commissioned groupcast** to group **0x0B84**;
  - the GPD key in clear inside the NWK-encrypted frame;
  - the frame counter.
- Unicast, lightweight-unicast and derived-groupcast pairings are never sent.
- Bidirectional commissioning (GPDF with `rxAfterTx=1`):
  - zigpy answers with *GP Response* (0x06) carrying Commissioning Reply
    (0xF0). TempMaster is the `gppShortAddress` from the Commissioning
    Notification, and the Response includes the TX channel;
  - it then waits for Success (0xE2);
  - a Channel Request is answered with Channel Configuration (0xF3) in the
    same way;
  - with `green-power-bidirectional` and a MAC that transmits at an
    instant (`zigbee-mac` `timed-tx`) the coordinator's own proxy reports
    the bidirectional capability, so zigpy may elect it TempMaster: the
    Response it loops back is queued in its gpTxQueue and sent gpTxOffset
    after the GPD's next `rxAfterTx` GPDF. Without timed transmission
    (the EFR32 Series 2 backend for now) bidirectional commissioning only
    works through another proxy that has a gpTxQueue.

**Operation**

- GP Notification payloads are parsed strictly: **trailing bytes are an
  error**.
  - `gppShortAddress` and the GPP-GPD link byte are present only if
    `proxy_info_present` or `rx_after_tx` is set.
  - For security level 0 the frame-counter field must carry the MAC sequence
    number, because zigpy de-duplicates unsecured GPDFs by it within 2 s.
- **A GPD without a quirk exposes no entities.** Every product needs a
  `GreenPowerQuirkBuilder` quirk:
  - it matches on `device_id`, `manufacturer_id`, `model_id` (or a SrcID
    range);
  - it adds entities that subscribe to `GreenPowerCommandReceived`.
  - The upstream quirks only cover Hue Tap and EnOcean PTM215Z/216Z, which
    appear as event entities.
- **The user's existing GP sensors use this pattern** (DIYRuZ FlowerX GP and
  EfektaLab BGT1 GP; their quirks are in `/config/custom_zha_quirks`):
  - they commission with DeviceID 0x33 or 0x30, manufacturer 0x6D6B and model
    0xF100|bits or 0xF200|bits;
  - they then send **unsecured Multi-Cluster Reporting (0xA2)** with ZCL
    MeasuredValue encodings.
  - **Our GPD app follows the same pattern**, so a quirk can reuse that
    shape.
- An open zigpy PR (#1959, "GPDF sending") may add sink-side transmission
  later. We do not depend on it.

What this means for the design:

| Item | Required for ZHA? |
|---|---|
| Pre-commissioned groupcast with NWK alias | **Yes**: the only mode the sink pairs |
| Exact Notification and Commissioning Notification encodings | **Yes**: strict parser |
| MAC sequence number as the level-0 counter | **Yes**: zigpy de-duplication |
| gpTxQueue and GP Response | Only for bidirectional GPDs |
| Derived groupcast, lightweight and full unicast | No (spec or certification only) |

## 2. Layers and feature flags

The protocol crates keep every GP flag **off by default**. Zigbee 3.0
requires Proxy Basic on every router; a router product turns it on with
`router-app/green-power` (the PMG24 network co-processor enables the sink
and its extensions through `zigbee-runtime/green-power-ncp`).

| Layer | Feature (`zigbee-gp` / `zigbee-runtime` / `router-app`) | Contents |
|---|---|---|
| (a) Proxy Basic | `proxy` / `green-power` / `green-power` | dGP stub (version-3 demux, GPDF codec, security processing for proxy-table entries), proxy table plus journal, duplicate filter, commissioning mode, Commissioning Notification, Notification tunnelling with alias TX |
| (c) Combo / Sink | `sink` (implies `proxy`) / `green-power-sink` / `green-power-sink` | GP server on GPEP: Sink Table plus journal, direct and tunnelled commissioning, Pairing on air (§3.7) |
| sink extensions | `channel-request`, `involve-tc`, `key-provisioning`, `app-description`, `pairing-search` / `green-power-channel-request`, `green-power-involve-tc`, `green-power-key-provisioning`, `green-power-app-description`, `green-power-sink-pairing-search` | §3.9–§3.13 |

Upstream's layers (a+) bidirectional commissioning, (b) full proxy and (d)
GPD application were removed in the PMG24 prune (`8b75a517`).

`security-level-1` is not a separate flag. Level 1 costs a few dozen bytes,
and zigpy rejects it anyway.

## 3. Architecture

### 3.1 Placement

```text
apps/router (green-power) ─┐
zigbee-runtime (green-power|-sink)      │
   ├─ RX demux: NWK FC proto==3 ────────┼─► zigbee-gp::dgp
   ├─ GP cluster client/server (EP 242) │   zigbee-gp::proxy
   ├─ GpProxyJournal (product partition)│   zigbee-gp::sink
   └─ alias TX via APS/NWK              │   zigbee-gp::frame
zigbee-nwk  (+alias request fields, cfg)│   zigbee-gp::security (zigbee-crypto CCM*)
zigbee-mac  (+mac_seq in indication, cfg)
```

- **New crate `zigbee-gp`** (`no_std`, heapless, no allocation). It depends
  only on `zigbee-types`, `zigbee-crypto`, and `zigbee-mac` (for its types).
  Modules:
  - `frame`: GPDF parse/build, ApplicationID 0 and 2, extended NWK FC;
  - `security`: GP CCM* nonce, levels 1–3, key en/decryption with the
    TC-LK;
  - `dgp`: duplicate filter (gpDuplicateTimeout 2 s, by MAC seq or security
    counter) and gpTxQueue;
  - `proxy`: proxy table and commissioning state machine;
  - `sink`;
  - `cluster`: exact codecs for the GP commands, golden-tested against
    zigpy's encodings.

  Protocol crates get no new dependency on it.
- **RX demux:** the runtime checks bits 2–5 of the NWK frame control before
  `process_incoming_with_replay_commit` calls NWK parsing (protocol 3 →
  `zigbee_gp`). `zigbee-nwk` keeps rejecting version 3; it does not need to
  know about GP.
- **MAC:**
  - `McpsDataIndication` gains `#[cfg(feature = "green-power")] mac_seq: u8`.
    It is needed for unsecured de-duplication and for the level-0 counter.
  - GPDFs are sent with no source address, a 0xFFFF destination and no ACK;
    `SoftMacCore::accepts_destination` already accepts them.
  - A radio with a hardware address filter must be verified to pass frames
    that have no source address (the EFR32MG24 frame filter does).
- **NWK/APS alias TX** (feature-gated): `apsde::DataRequest` already has
  `alias_src_addr`/`alias_seq`, but nothing reads them.
  - Add `use_alias`, `alias_src`, `alias_seq` to the NLDE data request.
  - The broadcast transaction table (BTT) entry is keyed by alias
    source/sequence, so several proxies' copies collapse.
  - Address-conflict detection must not treat frames sourced from an alias
    as a conflict *(test item)*.
- **Timed TX (bidirectional only):** `zigbee-mac` `timed-tx`
  (`MacDriver::transmit_raw_at`, `MacFrame::rx_end_us`) with
  `zigbee-gp` `proxy-bidirectional` and `zigbee-runtime`
  `green-power-bidirectional`. The mock MAC implements it; the soft MAC and
  so the EFR32 Series 2 backend do not yet. Without it the proxy clears the
  bidirectional bits in gppFunctionality and Commissioning Notification and
  rejects a GP Response that appoints it TempMaster, so it never claims
  support it lacks.

### 3.2 Proxy data flow

1. Process a received GPDF in this order:
   1. version 3;
   2. frame type data or maintenance;
   3. ApplicationID;
   4. duplicate filter;
   5. proxy table lookup.
2. Choose the action by mode and table state:

   | State | Action |
   |---|---|
   | Commissioning mode, any GPD | Commissioning Notification after the tunnelling delay. Unicast to the commissioning sink if that was requested, otherwise broadcast 0xFFFD. If security fails, set `security_failed` and append the MIC |
   | Operational, entry found | Check security level and key type against the entry, check the frame counter is above the stored one, decrypt (level 3). Then send a GP Notification for each sink group (alias source = derived or entry alias; alias NWK seq and APS counter = MAC seq − 9, GP 1.1.2 A.3.6.3.3.2), and lightweight/full unicast to each listed sink |
   | Operational, no entry | Drop |

3. Handle GPEP commands:
   - *Pairing:* add or remove a sink, or remove the GPD; store key, counter,
     alias, radius;
   - *Proxy Commissioning Mode:* window, exit-on-first-pairing, unicast
     flag;
   - *Response:* if TempMaster is this node, queue the frame in gpTxQueue on
     the given channel;
   - *Proxy Table Request:* answer from the table.
4. On the first transmission the proxy defers by the GP 1.1.1 tunnelling
   delay (A.3.6.3.1): Dmin_u = 5 ms (rxAfterTx = 0) or Dmin_b = 32 ms
   (rxAfterTx = 1), plus (3 − Link quality) × 32 ms. The TempMaster for the
   GPD and, in full unicast, a FirstToForward entry use the shortest delay;
   the v1.0a distance formula (Dmin 15 ms, up to ~100 ms for most links) is
   no longer used. Link quality is banded from RSSI (≥ −70 dBm Excellent,
   ≥ −85 High, ≥ −95 Moderate, else Poor), which matches what commercial
   proxies report on air (§6.8). A pending Notification is cancelled if an
   identical one from another proxy is heard first (A.3.5.2.1); for
   rxAfterTx frames only if that proxy is bidirectional-capable, its TX queue
   is not full when reported, and it has a better link (or an equal link and
   a lower address). Commissioning Notifications do not report the TX-queue
   state. `Proxy::forward_stats()` counts forwards sent and cancelled,
   and the runtime logs each cancellation at debug level.
5. Commissioning mode transitions are reported as `CommissioningEvent`
   (entered with its window, replaced by a new enter from the same sink, or
   left on explicit exit / first pairing). A window that elapses is
   reported once by `Proxy::take_commissioning_timeout()`. The runtime logs
   all of them at info level.

### 3.3 Persistence

**`GpTableJournal`**

- Two 4 KiB sectors in a **product-owned** partition, following the
  `ApsTableJournal` pattern.
- Records are bound to the extended PAN ID. CRC, a generation counter and
  rollover are handled explicitly.
- A proxy entry is about 72 B: GPD ID, endpoint, options, security
  options, key, counter, alias, radius, search counter, up to 2 sink groups,
  up to 2 lightweight sinks.
- Sink-table records share the journal as a distinct record kind (`ZBGS`,
  implemented, §3.7); translation records are not implemented.
- Leaving the network or a factory reset clears the journal.

**Proxy-side and sink-side GPD frame counter: adaptive persistence**

Implemented 2026-11-16 (`zigbee_gp::counter`, used by the Proxy Table and
the Sink Table), after upstream's combo light showed the batched-only cost on
hardware: after a power cycle the GP switch looked dead for ~55 presses
(§6.10). User decision: rare GPDs (switches) are written on every
accepted frame, frequent ones (sensors) stay batched.

- Per accepted protected frame: an *event* command (GPD command ID below
  0xA0: Off/On/Toggle, level, scenes, door lock, generic switch, ...) is
  written exactly while a per-table token bucket allows it
  (`exact_counter_burst` 16, refilled one per `exact_counter_refill_ms`
  60 s, so at most ~1,440 exact writes a day per table); reports
  (0xA0..), manufacturer commands and events beyond the budget are
  batched. Every mode change is written together with the counter:
  entering exact writes the current counter; leaving exact writes the
  current counter as batched, so the batched floor covers what follows.
- The stored mode (exact flag) belongs to the stored counter. Restore uses
  the stored counter itself when exact, `stored + N − 1` when batched.
  A new entry (GP Pairing or sink commissioning) starts exact; its first
  report switches it to batched with one write.
- Journal: the exact flag is bit 0 of the counter record's byte 6 (written
  zero and never read by earlier firmware, inside the record CRC). A full
  record carries no flags, so after a full record the journal immediately
  appends a counter record per exact entry ("re-assert") and never places a
  full record in a sector's last slot while one must follow (it rolls
  over). Journals without flags, and a torn re-assert, restore batched,
  which is safe; earlier firmware reading a new journal restores batched.
- Wear (2 × 4 KiB `zbnv` sectors; a counter record is 32 B; with the sink
  a full record is a 2 KiB slot pair, so 63 records fit per sector before
  a full rewrite erases the other sector; Proxy-only: 95):

  | load | records/day | erases/sector/day | 100k-cycle SPI NOR | 10k-cycle internal flash |
  |---|---:|---:|---:|---:|
  | switch 1,000 presses/day, sink + proxy entry (2 records/press) | 2,000 | 15.9 | 17 years | 1.7 years |
  | switch 1,000 presses/day, proxy only | 1,000 | 5.3 | 52 years | 5.2 years |
  | sensor every 60 s (batched) | 22.5 | 0.18 | > 100 years | 150 years |
  | budget ceiling, both tables (2 × 1,440 + fallbacks) | ~2,900 | ~23 | 12 years | 1.2 years |

  A switch pressed 1,000 times a day is an extreme load; products on
  10k-cycle internal flash (such as the EFR32MG24) that expect it should raise
  `exact_counter_refill_ms` or give the GP journal more sectors.
- Host tests: `zigbee_gp::counter` (budget, reboot after 1/2/64/65 frames
  in both modes, mode changes with a reboot after every frame never accept
  a counter twice), proxy and sink reboot tests with real GPDFs in both
  modes and beyond the budget, journal tests (flag round trip, flag-only
  change as a counter record, legacy and torn flags restore batched, full
  record leaves room for the re-assert), runtime end-to-end (the sink's
  first Toggle after a journal reboot is accepted).

**Batched mode (reports, events beyond the budget)**

- Authoritative in RAM.
- Checkpointed lazily: when it has advanced by `counter_persist_stride`
  (`N`, default 64) since the last written value, or with any other table
  change. GPDFs and GP Pairings share the stride.
- A GP Pairing that changes nothing but the counter, and does not complete
  the stride, is not written. A counter decrease (a re-commissioned GPD) is
  always written, so the stored value never exceeds the live one.
- Skip-ahead on restore: every counter accepted since the last write is
  below `stored + N`, so `Proxy::restore` sets a protected entry's counter
  to `stored + N − 1` (saturating) and keeps `stored` as the persisted
  value. Replays of anything seen before the reboot are dropped as stale;
  the first frame above the floor is forwarded and written at once. Entries
  without security (MAC sequence window) are restored unchanged.
- Cost: after a router reboot up to `N − 1` genuinely new frames per
  batched GPD are rejected until the GPD's counter passes the floor: about
  an hour for a sensor reporting every 60 s. Switches no longer pay it
  (exact mode above).
- Remaining window: a frame accepted after its write was triggered but
  before the journal write in the same router loop pass completed. The sink
  checks counters again (zigpy keeps `frame_counter`).
- Host tests (`zigbee-gp` proxy tests): reboot skip-ahead rejects replays
  of every pre-reboot counter and accepts the first frame above the floor;
  a reboot after a stride write uses the new floor; stride 1 restores the
  exact counter; saturation at `u32::MAX`; unsecured entries keep their
  counter. The runtime and `router-app` lifecycle tests restore through
  the journal.

**GPD outgoing frame counter (security levels 2/3)**

- It must never be reused, so it is reserved ahead: each record reserves
  `counter + 1024`.
- On boot the device resumes at the last reservation.
- The two-sector append journal sees one flash write per 1024 frames.
- An interrupted write, erased flash, a bad CRC and generation wrap all
  have host tests.
- The same journal holds the GPD key (random from the TRNG on first
  commissioning) and the operational channel.

No board crate gets GP storage. Products own the partitions.

**Compact counter records** (`zigbee-runtime/src/gp_store.rs`,
`GP_COUNTER_RECORD_SIZE` = 32). A change that only moves security frame
counters no longer rewrites the 1 KiB snapshot. The journal appends one
32-byte record per changed entry after the newest full record, in the
same sector:

| Bytes | Field |
|---|---|
| 0..4 | magic `ZBGC` |
| 4 | version 1 |
| 5 | entry index in the full record |
| 6..8 | zero |
| 8..12 | generation of the full record it amends |
| 12..16 | GPD tag: CRC32 of the entry's encoded GPD ID bytes |
| 16..20 | frame counter (LE) |
| 20..24 | CRC32 of bytes 0..20 |
| 24..28 | commit marker `CMIT`, written after the body |
| 28..32 | left erased |

- On load the newest full record is read, then the 32-byte units after
  it are walked up to the first fully erased unit. A record is applied
  only if its CRC and commit marker are valid and its generation, index
  and GPD tag match an entry that carries a counter
  (`proxy::Entry::encoded_layout`). Torn, corrupt or foreign records are
  skipped; a later valid record wins.
- `commit` compares the new snapshot with the stored one with the counter
  bytes masked. Identical: nothing is written. Only counters differ: one
  record per changed entry, each read back. Anything structural (entry
  added or removed, flags, groups, key, a re-pair) or a full sector: a new
  full record with a new generation, which makes every older counter
  record stale, rolling over to the other sector as before.
- The first GPDFs after a pairing set `in_range` and `first_to_forward`
  (Table 39 flags) without a write of their own, so the next stride write
  after a pairing is one full record; after that only counter records.
- Geometry: the 24-byte body and the 4-byte marker must be multiples of
  the flash write size and the 32-byte unit of the read size. All current
  products qualify (write size ≤ 4); other geometries keep the full-record
  path only.
- Compatibility: the full-record format is unchanged, so the GP
  partitions already written by earlier firmware load as-is and start taking counter records. Older firmware
  ignores `ZBGC` units and never writes over them (it only uses fully
  erased slots).
- Downgrade caveat: an older image restores only the full record's
  counter plus its skip-ahead (`N − 1`), so a counter recorded only in
  compact records more than `N − 1` past that value could be accepted
  again by the older image. Downgrading the router firmware therefore
  reopens a replay window for frames sent since the last full record.
- Host tests (`gp_store`): compact records fill a sector (96 per 4 KiB)
  then roll over; an unchanged snapshot is not written; a structural
  change drops older counter records (including a higher counter from
  before a re-pair); torn and corrupt records are skipped; records for
  another generation, index or GPD are ignored; a hand-built legacy
  journal loads byte-identical and accepts counter records; end to end
  with `Proxy`, real GPDFs and AES: reboot skip-ahead from a compact
  record rejects every replay and accepts the first frame above the
  floor.

**Flash endurance.** A full record is a 1024-byte slot; the rest of the
sector takes 32-byte counter records. A 4 KiB sector therefore takes 1
full + 96 counter updates per erase (8 KiB: 1 + 224), against 4 (8)
updates per erase before. Each GPD causes one counter update per `N`
frames. Years until 10,000 erase cycles per sector (internal flash such as
the EFR32MG24's); SPI NOR flash rated for 100,000 cycles lasts ten times
longer:

| GPDs reporting every 60 s | `N` = 16 | `N` = 64 (default) | `N` = 64, full records only (before) |
|---|---:|---:|---:|
| 1, 4 KiB sectors | 59 y | 236 y | 9.7 y |
| 1, 8 KiB sectors (EFR32 Series 2 page) | 137 y | 548 y | 19.5 y |
| 10, 4 KiB sectors | 5.9 y | 23.6 y | 0.97 y |
| 10, 8 KiB sectors | 13.7 y | 55 y | 1.9 y |

`N` = 64 stays the default: it was chosen to keep one 60 s GPD near ten
years with full records only, and with compact records it leaves margin
for ten GPDs, structural changes and re-pairs. A product with a
switch-only, proxy-only deployment can now pick a small `N` (fewer
frames lost after a reboot) at an acceptable wear cost.

### 3.4 ZCL

- Fix the attribute IDs in `zigbee-zcl/src/clusters/green_power.rs`:

  | Range | Attributes |
  |---|---|
  | Sink, 0x0000–0x0007 | gpsMaxSinkTableEntries, SinkTable, CommunicationMode, CommissioningExitMode, CommissioningWindow, SecurityLevel, Functionality, ActiveFunctionality |
  | Proxy, 0x0010–0x0017 | |
  | Shared, 0x0020–0x0022 | |

- Add the missing commands:

  | Direction | Commands |
  |---|---|
  | Client → server | 0x05 Sink Commissioning Mode |
  | Server → client | 0x00 Notification Response, 0x08 Translation Table Response |

- **Proxy-only builds** expose a GP **client** on endpoint 242.
  gppFunctionality is computed from the enabled features. For Basic it is
  believed to be 0x09AC2F, the EmberZNet/ZBOSS value *(verify 1.1)*.
  gppActiveFunctionality is 0x0000FF.
- **Combo builds** add the GP **server**.
- Endpoint 242 is added to the simple descriptor only when the feature is on.
  `compact-single-endpoint` (`MAX_ENDPOINTS` = 2) needs checking for room.

### 3.5 Router integration

Implemented: the product owns a `GpProxyJournal` over its GP partition and
the composition root attaches it with `set_green_power_store`; a router
built with `green-power` and no store fails `GreenPowerStoreMissing`
instead of running without persistence. The Device_annce alias defence
draws its delay from the NWK routing jitter PRNG, not
`MacDriver::fill_random`, which may be a slow or blocking entropy source.

Design notes:

- `apps/router` gains a `green-power` feature that forwards to the runtime.
- The product provides:
  - the GP journal partition;
  - table sizes (const generics; Basic default 8 entries);
  - commissioning exit policy;
  - the TX power used for GPDF replies.
- The composition root changes by one constructor argument at most.
- The runtime ticks GP timers (commissioning window, tunnelling delay,
  gpTxQueue lifetime, checkpoint) from the existing monotonic clock.

### 3.7 Combo / Sink (as implemented, opt-in)

No GP specification text is available. Wire formats and behaviour follow
the certified Silicon Labs GP 1.1 sink (gecko_sdk `app/zcl/green-power.xml`;
`protocol/zigbee/app/framework/plugin/green-power-server/`
`green-power-server.c`, `green-power-security.c`,
`green-power-server-gpd-cmd-maps.c`) and zigpy; the code names the gecko_sdk
routine each path mirrors.

**Layers.** `zigbee_gp::sink::Sink<N, Q>` is sans-IO like the proxy: it
takes direct GPDFs (`on_gpdf`), GP server commands (`on_server_command`),
attribute reads and writes, and the local commissioning API, and the caller
drains network frames (`poll`), translated commands (`take_command`), GPEP
group changes and application events. `zigbee_gp::translation` holds the
built-in GPD → ZCL map. `zigbee-runtime` (`green-power-sink`) owns a
`Sink<8, 4>` next to the proxy (`gp_sink*` API).

**Decisions.**

- A GPDF heard directly goes to the proxy *and* to the sink, each with its
  own security check, counter and duplicate filter. The proxy still
  tunnels it for other sinks (for example ZHA through the shared Proxy
  Table); nothing is tunnelled to this node.
- The sink's own GP Pairing is *not* looped back into the local Proxy
  Table (gecko_sdk does that because its sink only sees GPDFs through its
  proxy). Other sinks' Pairings still populate it, so multi-sink forwarding
  is unchanged and a single-sink combo sends no useless groupcast per press.
  The sink's GP Proxy Commissioning Mode is not looped back either.
- The sink needs neither the bidirectional nor the full proxy, nor a
  timed-TX MAC: `green-power-sink` implies only `green-power`, so it builds
  on every router MAC. Bidirectional commissioning
  through another proxy as TempMaster always works. For a GPD the combo
  hears directly, `green-power-bidirectional` is needed as well: then a GP
  Response from the sink that appoints this node TempMaster is handed to
  the local proxy (its gpTxQueue sends the Commissioning Reply), because
  the broadcast does not come back to the sender, and gpsFunctionality
  bit 6 is advertised only while the MAC can transmit at an instant.
  Without it such a GPD is refused (`NoTempMaster`).
- Translated commands are dispatched through the runtime's local ZCL
  dispatcher to the configured endpoint as locally originated, non-unicast
  commands (source: own NWK address, endpoint 242; Disable Default
  Response), so no ZCL response goes on air and the application sees the
  usual `CommandReceived` event. Untranslated commands (attribute reports,
  scenes, generic switch, …) are `sink::Event::GpdCommand` events.
- Group membership of GPEP is shared: neither table leaves a group the
  other still needs.
- Defaults are the gecko_sdk attribute defaults: derived groupcast, exit on
  first pairing, 180 s window and **gpsSecurityLevel 0x01: only GPDs with
  security level 2 or 3 are commissioned. A level-0 (unsecured) GPD is
  refused (`SecurityPolicy`) unless the product opts in by setting
  `sink::Config::security_level` to 0** (or a sink writes attribute 0x0005).
  This is a deliberate choice (user decision 2026-11-15): an unsecured
  switch can be replayed or spoofed by anyone in radio range. Commissioned
  groupcast requires a product-configured group. Written attributes are
  volatile.
- Protected GPDs must send their key (TC-LK wrapped or clear): this sink
  provisions none. Security level, key type and frame counter are checked
  for direct GPDFs and for Notifications (gecko_sdk
  `emberAfGreenPowerClusterGpNotificationCallback`); unprotected entries
  rely on the 2 s duplicate filter, as gecko_sdk and zigpy do.
- GP Notification Response is sent to unicast GP Notifications: for full
  unicast pairings with FirstToForward for the proxy whose copy arrived
  first, and with NoPairing for a GPD without a pairing. gecko_sdk's sink
  does not send it; the semantics are those our proxy (`proxy-full`)
  expects.
- A Commissioning Notification with "security processing failed" (for
  example the Success of a bidirectional commissioning, which the proxy
  cannot open yet) is verified and decrypted with the pending key after
  rebuilding the GPDF header (gecko_sdk `prepareHeader`). SrcID GPDs only.
- Protected Sink Table counters use the adaptive persistence of §3.3
  (exact for events, batched with stride 64 for reports); unprotected
  sequence numbers are not persisted.

**Persistence.** The GP snapshot carries the Sink Table after the Proxy
Table and `GpProxyJournal` stores both:

- a snapshot with sink entries is a pair of slots in one sector: a `ZBGS`
  sink record (full-record layout), then the `ZBGP` Proxy Table record of
  the same generation, flagged as paired in byte 7 (zero and unchecked in
  the original format); the `ZBGP` commit marker commits both;
- load pairs only a flagged newest `ZBGP` with the `ZBGS` of the same
  generation in the slot before it, so a torn pair or an orphan sink
  record left by an interrupted write is never applied;
- sink counters use the 32-byte counter records with bit 7 set in the
  entry index;
- a snapshot without sink entries is written exactly as before, existing
  proxy journals load unchanged, and firmware without the sink skips
  `ZBGS` slots and sink counter records (host-tested in the sink-less
  build). A 4 KiB sector holds two pairs instead of four full records.

**Validation.** Host only: `zigbee-gp` sink unit tests (entry codec and the
gecko_sdk layout, commissioning mode, direct and tunnelled commissioning,
bidirectional commissioning with a tunnelled Success, security policy,
translation, replay and duplicate handling across proxies, Notification
Response, decommissioning, Sink Table Request, attributes, restore
skip-ahead); zigpy golden vectors (the sink's GP Proxy Commissioning Mode
enter/exit, GP Pairing and GP Response with Commissioning Reply are
byte-identical to zigpy's, and zigpy-built Commissioning Notifications and
Notifications are consumed); `gp_store` sink journal tests; and the runtime
end-to-end test (sink commissioning mode → Commissioning GPDF heard
directly → Sink Table entry and GP Pairing on air → secured Toggle switches
a local On/Off cluster → replay rejected → a GP Notification from another
proxy toggles it back and its duplicate is dropped → two reboots through
the journal keep the entry and its counter floor).

**Products.** Upstream's first combo product (the ESP32-H2-Zero combo light)
and its hardware results are in the history at `09c8223`. In this
repository the PMG24 network co-processor is the only sink; its host
decides sink authority over the EmberZNet host protocol.

**Not covered.** GP endpoint 242 is not in the node's Active Endpoint list or
  simple descriptors (as for the proxy); ZHA does not need it for a proxy
  or for this sink, but a GP 1.1 combo should advertise it.

### 3.9 GPD Channel Request on the sink (opt-in)

A GPD that does not know the network's channel (a factory-new switch
without a scan, or one that lost its channel) toggles channels and sends
Channel Request GPDFs: Maintenance frames without a SrcID, one payload byte
naming the channel it listens on next (low nibble) and the one after (high
nibble), channel - 11. A sink in commissioning mode answers with a GP
Response for GPD ID 0 carrying a Channel Configuration (operational channel
- 11, Basic bit 0x10). The TempMaster transmits it on the GPD's next receive
channel when the GPD's next Channel Request opens the window; the GPD then
commissions on that channel.

**Code.** `zigbee_gp::sink` module `maintenance` (feature `channel-request`):

- **Direct reception (combo):** the runtime already passes every GPDF to
  the sink; a Maintenance frame without a GPD ID now reaches
  `on_maintenance_gpdf` instead of being dropped. The TempMaster is this
  node's own proxy, so the combo needs `green-power-bidirectional` (timed
  TX); without it the request is dropped with `NoTempMaster`.
- **Through proxies:** a Channel Request tunnelled in a GP Commissioning
  Notification (or GP Notification) must come from SrcID 0 with rxAfterTx
  set; the TempMaster is the forwarding proxy (its `ProxyInfo` short
  address), as gecko_sdk `handleChannelRequest` does. Any other GPD ID is
  `Invalid`, a missing receive window is `NoTempMaster`.
- **Policy:** only in sink commissioning mode (gecko_sdk answers tunnelled
  requests at any time; proxies forward them only in commissioning mode).
  A GPD repeats its request several times per channel: the same answer for
  the same TempMaster and channel is not queued again within 1 s
  (`REPEAT_SUPPRESSION_MS`).
- **Delivery off the operational channel:** the TempMaster must switch to
  the GPD's receive channel (`proxy-full`, A.3.9.1 step 8). The combo light
  has no full proxy: it delivers only when the GPD listens on the
  operational channel, and leaves other channels to a full-proxy
  TempMaster.
- gpsFunctionality adds bit 12 (GPD maintenance). The NCP reports an
  answered request as `EVT_GP_FRAME` result 6 with SrcID 0.

Proxy forwarding on routers was already in place: a Proxy Basic in
commissioning mode tunnels a Channel Request in a GP Commissioning
Notification, and a bidirectional proxy delivers a Channel Configuration
for SrcID 0 from its gpTxQueue on the GPD's next Channel Request (§3.2,
`proxy` host tests).

### 3.10 gpsSecurityLevel InvolveTC (opt-in)

GP 1.1 reserves bit 3 of gpsSecurityLevel for a commissioning that
involves the Trust Center; no GP 1.1 sink implements such a procedure (the
ZBOSS API documents it as always zero). gecko_sdk nevertheless maintains
the bit and acts on it, and a commissioning tool can write it, so a sink
that talks to Silicon Labs tools behaves the same way here:

- **Derivation** (`ZigbeeDevice::gp_sink_derive_involve_tc`, gecko_sdk
  `writeInvolveTCBit` at the first NETWORK_UP): an install-code
  (non-default preconfigured) Trust Center link key at the join sets it,
  a distributed network clears it, the default ZigBeeAlliance09 key leaves
  the configured value. The join kind comes from the persisted
  `bdbNodeJoinLinkKeyType`, so a resumed node derives the same value. The
  combo light derives it once per join; a later write by a tool sticks
  until the next join.
- **Effect:** GP Sink Commissioning Mode is answered with UNSUP_COMMAND,
  the local commissioning API fails and Commissioning GPDFs (direct or
  tunnelled) are dropped with `sink::Discard::InvolveTc`.
- **Trust Center sinks:** a sink that is itself the Trust Center is not
  stopped (`Sink::set_trust_center`; a coordinator network co-processor sets it). The TC is
  involved by construction; its host decides which GPDs it keeps. This
  differs from gecko_sdk, which refuses commissioning on any node with the
  bit set. The NCP's `GP_SINK_CONFIG` therefore accepts bit 3.
- Without the feature the bit stays read-only zero in writes
  (INVALID_VALUE) and a configured bit refuses commissioning, as before.

### 3.11 GPD key provisioning (opt-in)

Until now the sink only accepted the key a GPD sent in its Commissioning
GPDF (in clear or TC-LK protected). With `key-provisioning` it also
provides keys and accepts keys known out of band (`zigbee_gp::sink`
module `keys`, following gecko_sdk `sendCommissioningReply`,
`emberAfGreenPowerServerDeriveSharedKeyFromSinkAttribute` and
`sli_zigbee_af_gp_key_tc_lk_derivation`):

- **Shared key attributes.** gpSharedSecurityKeyType (0x0020),
  gpSharedSecurityKey (0x0021) and gpLinkKey (0x0022, default
  ZigBeeAlliance09) are writable over ZCL; on the NCP the host sets the
  first two with `GP_SET_SHARED_KEY`. The two keys are write-only: a read
  returns UNSUPPORTED_ATTRIBUTE (gecko_sdk returns them to any node).
- **Key for a GPD that asks.** A protected GPD that sets "GP security key
  request" in a bidirectional Commissioning GPDF gets the shared key in the
  Commissioning Reply when gpSharedSecurityKeyType is set and differs from
  the GPD's own key type: type 1 the network's active key (the runtime
  keeps it current), type 3 HMAC-AES-MMO(network key, "ZGP"), type 2 / 4
  gpSharedSecurityKey, type 7 HMAC-AES-MMO(gpSharedSecurityKey, SrcID or
  GPD IEEE). The Sink Table entry takes that key and key type; the
  pairing completes on the GPD's Success protected with it.
- **Protection.** The key is TC-LK protected with gpLinkKey and frame
  counter = the GPD's outgoing counter + 1 (A.1.5.8.3) when the GPD set
  key encryption in its Commissioning GPDF, when gpsSecurityLevel requires
  protected keys (bit 2), and always for the network key: gecko_sdk would
  send the network key in clear to a GPD that did not ask for encryption.
  gpLinkKey is also used to unwrap a GPD's protected key (gecko_sdk always
  uses ZigBeeAlliance09).
- **Out-of-band keys.** `Sink::provision_oob_key` holds up to 4 keys of
  GPDs whose key is known out of band (label, QR code); a protected GPD
  that commissions without sending a key uses it once. A GPD that
  re-commissions without a key keeps its Sink Table entry's key. On the
  NCP the host imports such a GPD directly with `GP_SINK_TABLE_PUT`.
- Vectors: the GP spec vectors of gecko_sdk
  `green-power-security-test-vectors.c` for the NWK-key derived group key
  (A.1.5.7.1), the derived individual key by SrcID and by IEEE address
  (A.1.5.7.2, A.1.5.12.1) and the protected Commissioning Reply key
  (A.1.5.8.3).

### 3.12 GPD Application Description on the sink (opt-in)

A multi-sensor or Compact Attribute Reporting (CAR) GPD describes its
reports before it is paired: its Commissioning command sets "application
description follows" (Application Information bit 5) and Application
Description commands (`0xE4`) follow, each with the total number of reports
and one or more report descriptors (report ID, optional timeout, data point
descriptors: cluster, server/client, optional manufacturer, attribute
records with ID, type, offset in the report and optional fixed value). The
format is decoded by `zigbee_gp::app_description` (strict: every
descriptor is validated, `MIN_REPORT_LEN` 10 as gecko_sdk).

**Sink behaviour** (`zigbee_gp::sink` module `descriptions`, feature
`app-description`; gecko_sdk `gpCommissioningNotificationApplicationDescriptionGpdf`
and `saveReportDescriptor`):

- A unidirectional Commissioning with the flag does not pair at once: its
  entry waits in the pending list and the sink collects descriptors for
  `APP_DESCRIPTION_TIMEOUT_MS` (20 s, gecko_sdk's multi-sensor timeout).
  Repeated Commissioning frames keep what was collected. One GPD is
  collected at a time (gecko_sdk has one timer); another GPD's collection
  replaces it. rxAfterTx together with the flag stays refused, as in
  gecko_sdk.
- Application Description commands are accepted directly or in GP
  Commissioning Notifications (not in GP Notifications), authenticated
  with the pending entry's key when protected. Report IDs must be below the
  total (at most `MAX_REPORTS` 32), the total must not change. Each frame
  with reports not seen before becomes one
  `sink::Event::ApplicationDescription` (GPD, total, the new descriptors as
  received); repetitions add nothing.
- When all reports are known the pairing completes (GP Pairing, events as
  any commissioning). If the frame that completed it had rxAfterTx, the
  sink sends a Commissioning Reply through that TempMaster and pairs on
  the GPD's Success (gecko_sdk `lastReportIdHasRxAfterTx`). The reply's
  contents are fixed by the Commissioning command: with `key-provisioning`
  a GPD that asked for a key gets it in this deferred reply, protected as
  in §3.11 with the Commissioning command's counter + 1. Other GPD
  commands do not complete a collecting commissioning.
- After the timeout the pending entry is dropped and
  `sink::Event::CommissioningFailed` reports `sink::Discard::DescriptionTimeout`
  (ZRHP reason 15). Leaving commissioning mode ends the collection.
- The sink does not interpret the descriptors (no CAR translation): the
  application or the ZRHP host does, from the events. CAR frames of the
  paired GPD reach the host as before (`EVT_GP_FRAME`).
- With `translation-table`: GP Pairing Configuration Extend / Replace with
  application information bit 5 is accepted when its descriptors are well
  formed (and reported as an event after the pairing); action 0b101 adds
  descriptors to the GPD being collected (completing its pairing) or
  reports them for a paired GPD, `NOT_FOUND` for an unknown GPD,
  `INVALID_FIELD` without descriptors. gecko_sdk's own 0b101 broadcast
  omits the application-information bit its decoder requires; such a frame
  is `INVALID_FIELD` here.

**Deviation:** gecko_sdk keeps the descriptors in RAM to build CAR
translations; this sink keeps only the received-report bitmap and hands
the descriptors out, so nothing grows the GP journal.

**NCP.** Upstream's ZRHP network co-processor (removed, history at
`09c8223`) enabled it: `EVT_GP_APP_DESCRIPTION` (`0x0A89`) carried each event, a frame that only advanced the collection is
`EVT_GP_FRAME` result 5 (decrypted with the pending entry's key), and the
completing frame result 2 with `EVT_GP_COMMISSIONED`.

**Images.** Hooks in `sink.rs` / `sink/configuration.rs` are line-neutral
`#[inline(always)]` calls into `sink/descriptions.rs`; upstream's
`combo-light` image (without the feature) was byte-identical (§4.10 in the
history).

### 3.13 GP Pairing Search (opt-in)

A proxy that hears a GPD it has no Proxy Table entry for (its table was
lost, or it joined after the GPD was commissioned) can ask the sinks with
GP Pairing Search (client → server `0x01`: options with the ApplicationID
and request bits for unicast, derived groupcast and pre-commissioned
groupcast sinks, the frame counter and the key; then the GPD ID). The codec
is `zigbee_gp::cluster::PairingSearch` (gecko_sdk `GpPairingSearch`
layout). Neither gecko_sdk (weak callback only, its client never sends it)
nor zigpy implements a behaviour; this one is ours:

- **Sink** (`zigbee_gp::sink` module `pairing_search`, feature
  `pairing-search`): a search for a GPD with a Sink Table entry in one of
  the requested communication modes is answered with GP Pairing (AddSink)
  built like the sink's commissioning GP Pairing
  (`sendGpPairingFromSinkEntry`), sent **unicast to the searching proxy**
  rather than broadcast (only that proxy lacks the entry); the frame
  counter and key are included only when requested. Unknown GPDs, other
  modes and the sink's own looped-back search get no answer.
- **Proxy** (`zigbee-runtime` `green_power/pairing_search.rs`, feature
  `green-power-pairing-search`): a data GPDF the proxy dropped with
  `NoEntry` (outside commissioning mode) queues a broadcast search (every
  sink kind, counter and key), sent after the proxy's own frames. GPDs of
  neighbouring networks are heard too, so searches are bounded: one per
  `SEARCH_GAP_MS` (60 s) from this node, the same GPD again after
  `SEARCH_REPEAT_MS` (15 min), the last `RECENT` (4) GPDs remembered. The
  GP Pairing answer is processed as any GP Pairing; the GPD's next GPDF is
  tunnelled. The state is per device (`green_power::State`), not persisted.
- The sink side is in the PMG24 network co-processor. The proxy side is in
  no image: our proxies persist their tables, the search is a recovery
  path, and a router image should not broadcast for foreign GPDs unless a
  product chooses to.

**Images.** The proxy hooks (`pairing_search::on_gpdf` / `poll`, the
`green_power::State` field) are line-neutral and compile to the previous code
without the feature: upstream's router images were byte-identical (§4.11 in
the history).

## 4. Size estimates

Upstream's estimates and its measurements (§4.1–§4.11) were taken on router
images of the removed chips. They are in the history: `git show 09c8223:docs/book/src/advanced/green-power.md`.

## 5. Risks

1. **The timed TX** (20 ms after the end of the GPDF, GP 1.1) on
   soft-MAC PHYs; removed with bidirectional commissioning (§3.1), so
   bidirectional is reported as unsupported. If GP 1.1 makes bidirectional commissioning
   mandatory for Basic, a PHY without timed TX is not compliant.
2. **Channel switching** for Channel Configuration (full proxy). The router
   leaves the operational channel for up to about 5 s and loses routing
   traffic while away. This stays opt-in in `proxy-full`.
3. **The alias NWK extension** touches the BTT and conflict detection, which
   is shared router code. It needs regression tests on the existing router
   images with the feature off and on.
4. **RAM and stack.** Proxy Basic adds at least 0.6 KB static RAM; the
   sink and its extensions add more. Mitigation: shrink table sizes.
5. **Strict zigpy parsing.** An encoding mistake is silently ignored by ZHA.
   Mitigation: golden vectors generated from zigpy's serializers and run as
   host tests.
6. **No real 802.15.4 sniffer** (hwlab only has `fake/radio0`). Timing
   claims for gpTxOffset and RX windows cannot be verified independently
   until a sniffer exists. *(Resolved upstream 2026-11-14 with an 802.15.4
   sniffer and injector.)* The GPD↔proxy path can only be inferred from
   counters.
7. **The GP 1.1 Basic spec text is missing.** The mandatory feature set and
   gppFunctionality are partly from memory or other stacks.
8. **ZHA entities need quirks.** "It works" also requires shipping and
   installing a quirk.

## 6. Hardware results

Upstream's hardware test plan, its lab results (§6.1–§6.13, on the removed
ESP32, EFR32MG22 and nRF52840 boards), its open questions and its
implementation order are in the history: `git show 09c8223:docs/book/src/advanced/green-power.md`. Green Power on the
EFR32MG24 is exercised through the PMG24 network co-processor
(`kufuchs1/pmg24_rust`).
