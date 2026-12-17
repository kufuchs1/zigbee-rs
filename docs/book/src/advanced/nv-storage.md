# NV Storage

Persistence separates physical flash, product layout, and Zigbee durability
semantics:

```text
chip HAL            flash controller and raw NOR operations
board               physical flash resource
product             bounded partitions, linker map, migration/reset policy
zigbee-runtime      journals and security/child semantics
application         when to restore, checkpoint, clear, or activate OTA
```

Partition addresses belong to the product, not a generic HAL or example loop.

## Security state

`SecurityStateJournal<F, SECTOR_SIZE>` is a two-sector atomic journal for:

- network identity and keys;
- outgoing NWK/APS counter reservations;
- exact incoming APS replay floors, bound to the authenticating key;
- parent and commissioned state;
- staged or previous secondary Network-Key state and update state;
- End Device Timeout client state.

Each record has a version, generation, CRC, read-back verification, and a
commit marker written last. The scanner tolerates erased, torn, corrupt, and
unknown-version slots and selects the newest valid generation.

Every journal's CRC is zlib's CRC-32 (`zigbee_runtime::nv_crc`), through a
256-entry table or, on a platform that installs one at start-up, a hardware
CRC engine (`nv_crc::install`; the EFR32MG24's GPCRC). An installed engine
computes every CRC a read checks; no table answers in its place. The table
is its check on every path, and an engine that disagrees with it even once
ends the run through its `disagreed` hook (the PMG24 NCP records a fatal
reset):

- a value that is written or remembered (`nv_crc::crc32_checked`: a
  record's CRC about to be stored, the Green Power counter records' GPD
  tag, the reporting fingerprint that decides whether a store is due) is
  the table's, and the engine computes the same bytes alike, so no record
  reaches flash that a table-only image could not read and no store is
  skipped on a wrong value;
- a read (`nv_crc::crc32_matches`, and for the Trust Center stream's
  whole-snapshot CRC `nv_crc::confirm_mismatch`) runs on the engine alone;
  a record whose CRC does not match is computed again by the table, which
  decides: corrupt when the table agrees with the engine, a failed engine
  when it does not. So a failing unit can never make a journal pass over an
  intact record to an older generation, or to none (for the identity
  record, that would put the factory EUI-64 in place of the restored one
  and wipe the network's keys).

Outgoing counters are reserved ahead in durable storage, in blocks of
`FRAME_COUNTER_RESERVATION_SIZE` (`0x400`, `zigbee-bdb`). After a crash, the
runtime resumes above the reservation rather than reusing a secured frame
counter.

Incoming APS replay floors use compact append-only records. A verified
APS-secured frame is committed after MIC verification but before relay, APS
acknowledgement, security-command dispatch, or ZCL side effects. Reboot
restores Trust-Center-link-key, application-link-key, and global
commissioning-key domains. If the append fails, the frame is dropped without
acknowledgement or application execution.

### Incoming NWK replay floors are RAM-only

Incoming NWK frame counters are never written to flash. The NWK layer's
replay table (`zigbee_nwk::security`, `MAX_FRAME_COUNTER_ENTRIES`: 64 in
`router` builds, 16 otherwise) is the only authority:

- a floor is keyed by the auxiliary-header sender IEEE address and the key
  sequence number, never by the routed NWK originator;
- the R22 incoming check (frame counter strictly greater than the floor) is
  unchanged and the floor only moves forward within a boot;
- an end-device build (`router` feature off) keeps one slot for its parent
  (the current parent, or the new parent while a secure rejoin response is
  verified) as long as the parent has no floor under that key sequence. Any
  other new sender needs a free slot beyond that reservation and is otherwise
  refused (fail closed). The parent takes the reserved slot or, when the
  table is full (for example after a rejoin to a new parent or a key switch),
  replaces the earliest-admitted floor of another sender; parent floors are
  never replaced. The replaced sender re-enters at the next counter it
  presents, so one earlier frame of it could be replayed. An end device
  receives unicasts only through its parent, so that window is limited to
  broadcasts heard directly from other neighbours;
- a `router` build makes room for a new sender, in this order: a free slot;
  a floor of the retained *previous* network key (reclaiming one seals that
  key so new senders under it are refused for the rest of the boot); the
  longest-silent floor whose sender has not been heard for the stale timeout
  (`security::Context::set_replay_stale_timeout_secs`, default
  `DEFAULT_REPLAY_STALE_SECS` = 3,600 s, at most `u16::MAX` s). Floors of the
  parent and of children are never evicted, and free or evictable slots stay
  reserved for a parent or child that has no floor yet. If nothing qualifies,
  the new sender is refused (fail closed). The silence clock runs in router
  NWK maintenance (one-second ticks) and resets on every accepted frame;
- a refused new sender is counted in `NwkRxSecurityStats::replay_table_full`
  and logged as `Replay table full — refusing new source`, separately from a
  real replay (`replay_rejections`, `Frame counter replay`: a counter below
  the floor) and from an exact duplicate (`duplicate_rejections`, logged at
  debug level: a counter equal to the floor, the last accepted frame once
  more, such as a neighbour's broadcast retransmission). Both are refused;
  `replay_drops` records the sources of real replays and counts a source's
  duplicates in its record without making one for them;
- floors for a key sequence are dropped only when that key is removed or its
  material is replaced. A key update whose snapshot fails to commit keeps the
  active key's floors and fences further receive until the snapshot commits;
- a reboot forgets every NWK floor.

This is the same trade-off as EmberZNet, ZBOSS and Z-Stack, which keep
incoming NWK counters in RAM. Until a sender's next frame re-establishes its
floor, a reboot lets an attacker replay one NWK frame that was captured under
the current network key. APS-secured traffic (Trust Center commands, key
transport, application-link-key data) stays protected by its durable APS
floors, and the device's own outgoing counters stay store-ahead reserved.

Stale eviction on routers has the same shape of trade-off within a boot: an
evicted sender re-enters at the counter of its next frame, so one frame it
sent before falling silent for the whole timeout could be replayed once. The
parent and children, whose traffic the device serves, are never exposed this
way. The alternative, refusing every new neighbour for the rest of the boot
once a dense network has filled the table, would cut a long-running router
off from legitimate new links.

The reason is flash endurance. Persisting every newer NWK counter appended
one journal record per accepted secured frame. On a Series 2 router with
8 KiB journal sectors (upstream measurement on an EFR32MG21) that measured about 285
appends per 65 s and about one sector rotation per minute (about 720 erases
per page per day; the device had already reached generation 3,165, about
1,580 erases per page). The 10,000-cycle Series 2 rating would wear the
journal out in about two weeks. The synchronous flash writes also stalled the main
loop and overflowed the radio receive ring.

Journals written by earlier firmware may still contain NWK replay records
(kind 0). The scanner skips them, the runtime never restores them, and the
next journal generation (rollover, retirement tombstone or retained-domain
rewrite) drops them physically. No format change, factory reset or rejoin is
required; the device resumes on the existing journal. Downgrading to an
earlier image is harmless for NWK floors: it sees stale or no NWK records and
re-learns them from traffic.

The coordinator NCP (`ncp-capacity`) reuses kind 0 for one more record, the
Trust Center's departure marker (`security_store::DepartedKey`): the EUI-64 of
a device a parent reported gone under its own key (or that left as the
coordinator's own child) in the source field, the departure order in the
counter field, the fingerprint of the link key the device was kept with in the
key-fingerprint field, and the selector `0xDE` in the key-sequence byte. The
device itself stays in the Trust Center journal with its key (an encoding
every image reads); the marker only says which such devices may be evicted,
oldest departure first, at most eight. This image carries markers into every
new generation and drops those that no longer name a device kept that way. An
image that predates them decodes the entry like any kind-0 record, skips it,
reads on (every APS floor after it in the same slot is restored) and leaves
it out of its next generation; the device is then kept without a marker,
which only means it is never evicted.

Persisted rejoin keeps `rejoin_pending` set across both secure and centralized
Trust Center attempts. When a Trust Center rejoin returns a current network
key, the runtime replaces the durable key/sequence, reserves the next outgoing
NWK counter range, and checkpoints the new parent plus Trust Center incoming
counter before `Device_annce` or normal traffic. A torn or failed checkpoint
therefore restarts from the previous committed key instead of announcing with
volatile security state. Distributed-security records never select this
fallback.

Do not replace the security journal with generic `LogStructuredNv`; their
durability contracts are different.

The default journal sector is 4 KiB. It has 32 slots. A router build can track
up to 112 active replay domains; a full rollover then consumes 28 replay slots
plus one state slot and leaves only 12 incoming-frame appends before the next
erase. The format fits, but that geometry is not an endurance claim.

Because only APS-secured frames append, the steady-state write rate follows
Trust Center, key-transport and APS-secured application traffic rather than
every routed NWK frame. Parent routers and coordinators with many APS-secured
peers should still use a larger protected partition (a practical starting
point is 16 KiB per logical sector, 32 KiB for the two-sector journal) and
product-specific lifetime testing.

A product fixes its logical sector size in the type while retaining the same
journal logic:

```rust,ignore
type SecurityStore =
    SecurityStateJournal<PartitionFlash, { PRODUCT_SECURITY_SECTOR_SIZE }>;

let store = SecurityStore::new_with_sector_size(
    partition_flash,
    0,
    PRODUCT_SECURITY_SECTOR_SIZE as u32,
);
```

`PartitionFlash` translates those relative offsets into the product-owned
protected address range. Boards never supply partition addresses or a
product-specific journal wrapper.

`SecurityStateJournal::FULL_TABLE_APPEND_CAPACITY` exposes the worst-case
number of incoming commits available after a full-domain rollover. Product
code and CI should assert an intentional lower bound for parent/coordinator
images.

Current security records use version 8
(`SECURITY_JOURNAL_FORMAT_VERSION`). Version 6 distinguished a future
staged Network-Key from the previous key retained after activation. Version 7
also journals a pending PAN-ID transition/broadcast, deferred
`Device_annce`, and the provisional-parent gate used after a restored secured
rejoin. Version 8 keeps the same 103-byte state and adds the explicit
local-child Network-Key forwarding intent. Older supported records decode
through explicit migration paths.
Downgrading to firmware that cannot understand the current
record version is not supported because selecting an older counter reservation
can create replay risk. Production secure-boot/OTA policy must therefore keep
its rollback floor at or above `SECURITY_JOURNAL_FORMAT_VERSION` once a device
has run this format. The journal exposes that epoch, but software inside the
application cannot stop an older bootloader-approved image from ignoring it.

## Trust Center state

`TrustCenterDeviceJournal` is a separate two-sector Coordinator journal. It
stores the authoritative device/link-key table, reserved APS link-key counter
ranges, durable key/removal transactions, application-key allowlists, and the
Network-Key rotation phase.

TC keys must be restored before re-applying APS replay floors: the independent
TC snapshot may contain an older incoming counter than the security journal.
`TrustCenterCoordinatorApp` gates RX and transaction retries until both restores
succeed, including when initialization is retried after a storage error.

TC version 3 added a bounded list of parent/device
removal intents for rejected unknown secured rejoins. These records contain no
link key and never imply admission. An intent commits before transmission and
is removed only after local command submission/removal and durable replay
retirement. Remote submission is not proof that the child departed.
Versions 1 and 2 migrate with an empty list. The maximum encoded snapshot is
3,088 bytes (513 more than v2), within the unchanged 4 KiB journal slot;
partition addresses and journal erase geometry are unchanged. An older
firmware must not be selected after committing a newer journal epoch.

Current records use version 4. It adds known/unknown router capability in
previously reserved bits and a propagation-wait rotation phase, without
increasing the snapshot or changing partition geometry. Versions 1 through 3
remain readable; migrated device roles stay unknown until an authenticated
`Device_annce`, rather than being silently classified as end devices.
Coordinator rollback policy must not cross version 4 after writing it.

Confirm-Key and application-key progress describes local submission, never
APS-ACK confirmation. State is published only after the journal write succeeds;
a failed completion write retains its volatile submission marker to avoid
reissuing the same command within the running process.

Rotation key material exists only in `SecurityStateJournal`. Trust Center
journal version 2 introduced only the target sequence, broadcast/unicast method,
phase, and per-device unicast transmission bits. These bits do not prove
end-device key installation. The cross-journal order is
therefore security-key checkpoint first, Trust Center intent second; startup
recognizes a next-sequence staged key left by a torn intent commit.

After Switch-Key, the security journal commits the active key and NIB sequence
before the Trust Center transaction is cleared. A reboot at any boundary
resends the idempotent operation or completes the already durable activation.
Production Coordinator rollback policy must not cross either
`SECURITY_JOURNAL_FORMAT_VERSION` or
`TRUST_CENTER_JOURNAL_FORMAT_VERSION`.

## APS tables and application keys

`PersistentApsTables<A>` stores network-bound bindings, groups, application
link keys, and reserved outgoing application-key counter ranges. Restore
rejects a foreign extended PAN ID and advances every restored outgoing
reservation before the key can transmit.

Application-key Transport-Key reception spans this store and the security
replay journal. The required order is:

1. hold completion of the authenticated key-table mutation, including any
   compatibility acknowledgement for a legacy incoming AR=1 command;
2. commit the APS-table snapshot;
3. append the APS replay floor to `SecurityStateJournal`;
4. commit live replay state and release any such acknowledgement.

If power fails before step 2, neither the key nor its APS replay floor exists
after reboot and a repeated delivery can install it. If power fails between steps
2 and 3, the restored identical key is retained without resetting counters;
the repeated delivery commits the missing replay floor before any legacy AR=1
acknowledgement is released. Normal security commands use AR=0 and do not
participate in APS acknowledgement or retransmission.
`NoApsTables` therefore disables application-link-key installation rather than
accepting a mutation that cannot survive reboot.

Bind/Unbind reception in a router application selecting `PersistentApsTables`
also spans both stores. ZDO prepares an owned response while applying the
mutation, without transmitting it. The application commits the APS snapshot;
the runtime then records the RAM NWK floor and commits the APS replay floor,
when present, before sending the APS ACK and finally the prepared ZDO response. A single pending
transaction blocks another store-backed receive/tick until completion.
Storage errors retain the transaction; ACK/response transport errors retain the unsent work for a
bounded retry on the next `step()`, without applying Bind/Unbind again.

Before the snapshot commits, a reboot retains the previous tables and does
not retire the incoming replay counter. After it commits, the binding mutation
survives reboot. The prepared response itself is RAM-owned, not a persistent
response cache. Compositions using `NoApsTables` retain their existing volatile
binding behavior.

## Generic application NV

`NvStorage` is the item API for non-security state. `LogStructuredNv<F>`
implements it over two NOR sectors.

## Settings journal

`settings_journal::SettingsJournal` keeps a few small records (at most 40
bytes each) in two NOR sectors of 64-byte slots, each with a magic, a layout
version, a generation and a CRC-32, its commit marker written last. Besides
its own record (kind 0, layout version 1) it keeps the newest record of up to
three further kinds (`SettingsKind`, `load_kind`/`store_kind`), written with
layout version 2 and the kind in byte 6. An image built before the kinds skips
those slots as another layout and keeps its kind-0 record; at its next change
of sector it copies only that one. This journal copies the newest record of
every kind when it changes sector: it reads them first, then erases the other
sector and writes them before the new record, so a power loss in between
leaves each of them in one sector or the other.

## Parent child table

Child persistence is intentionally separate from security state:

- `PersistentChildren<C>` is used by `ParentRouterApp`,
  `DistributedRouterApp`, `CoordinatorApp`, and `TrustCenterCoordinatorApp`;
- `ChildTableJournal<F>` stores bounded child snapshots;
- `NoChildren` is used by `RelayRouterApp` and `AlwaysOnEndDeviceApp`.

The child journal stores the extended PAN ID and each admitted child's
identity/configuration/timeout enumeration. It does not store NWK/APS outgoing
counters. Restoring a foreign-network or corrupt snapshot is an explicit
error and the stale record is cleared before fresh parent operation.

The current child record is version 5:

- version 3 added per-child pending Remove-Device state;
- version 4 added a selected replacement address for crash-safe address
  conflict recovery;
- version 5 adds durable DeviceLeft notification state and the
  remove-children Leave-cascade/rejoin intent.

The parent durably stages an authenticated Trust Center Remove-Device before
sending the network-secured NWK Leave. An rx-on child is removed after direct
delivery; a sleepy child remains owned while the command sits in the indirect
queue and is removed only after its poll is acknowledged. Queue expiry or
reboot retries the same durable transaction, with bounded local eviction after
three attempts.

Address reassignment commits the replacement before sending the unsolicited
Rejoin Response and reuses it after reboot. A departed child is no longer
restored as live, but its DeviceLeft record remains until a local Trust Center
indication is durably consumed or a remote
`Update-Device(DeviceLeft)` is successfully submitted to the lower layer and
that local-send completion is committed. This does not prove TC receipt.
Replay tombstones precede submission; a failed completion write retains a
volatile submission marker so the same boot retries only the journal write.
Reboot may repeat an uncommitted submission. A parent-directed
remove-children Leave persists every child removal and delays its own
Leave/Rejoin until the child table is durably empty.

Ordinary snapshots are written only when the child table fingerprint changes;
lifecycle transaction checkpoints are explicit writes. Factory reset clears
child persistence before recommissioning, even if the next network has the
same extended PAN ID.

## Journal pre-erase (`journal-pre-erase`)

A page erase stalls the main loop and, on chips whose flash calls mask
interrupts (upstream's ESP32 network co-processor, history at `09c8223`), the
802.15.4 driver, so it sends no automatic ACK and does not re-arm receive.
Without pre-erase, a coordinator's Trust Center stream journal (two 32 KiB halves, one 4 KiB slot per snapshot)
erased a whole half when it rolled over. That is eight 4 KiB erases
(26–37 ms each on the ESP32), back to back, inside the store, and a join triggers about
ten stores.

With the `zigbee-runtime` feature `journal-pre-erase`,
`trust_center_stream::Journal` and `ChildTableJournal` implement
`pre_erase_step()`. Each call erases at most one 4 KiB unit of the half that
does not hold the current record. The rollover then skips the units already
erased. Safety rules:

- only after the current record was validated in this boot (decoded on
  load, or written and verified); a framed-only scan does not qualify;
- progress is kept in RAM only. It is forgotten on rollover, clear, any
  storage error and an unvalidated rescan. After a reboot the rollover
  erases the full half again, so a power cut during a pre-erase can only
  repeat an erase. It never skips one;
- the rollover still writes the new record into an erased half and keeps the
  old half until the new record is verified. Torn-write and generation rules
  are unchanged.

Pre-erase alone does not change flash wear: the same erases happen earlier.
The worst case is one extra erase of a spare unit per reboot (progress
lost).

The network co-processor's `TcPort` (crate `ncp-core` in
`kufuchs1/pmg24_rust`) schedules the steps. A step runs only when all of
these hold:

- no secured frame for 150 ms;
- no pending APS ACK or indirect frame;
- permit-join is closed;
- at least 250 ms since the previous step;
- the platform, when it can tell, reports the radio idle-listening. On the
  ESP32 an erase that started while an automatic ACK was being sent left
  the driver stuck until its watchdog recovered it.

Once the spare is fully erased, the NCP also asks the Trust Center runtime
to compact (`TrustCenterRuntime::compact_journal`). This happens when the
current half is at least half used and its snapshot is not first in it. The
runtime re-stores its live state, which is already the durable state, with
`TrustCenterDeviceStore::compact`. That rollover lands in the pre-erased
spare: a write, no erase. The old half then becomes the spare and is
pre-erased in later quiet windows. A join that starts after enough quiet
time (about 2.5 s) has at least 12 slots of erase-free capacity, more than
its about ten stores. A compaction cut by power loss leaves the current
snapshot, like any rollover. Erasing between a join's frames instead
(tried on hardware) lost Transport-Key deliveries and failed one join.

Wear: a half can be retired with half of it unused. In the worst case
(stores spread out, a quiet window after each), a half takes the compacted
snapshot plus three stores, against eight stores in the plain journal. The
Trust Center erase rate per store is then at most 8/3 of the plain rate,
plus one 4 KiB write per compaction. Trust Center stores are rare: joins,
leaves, key events, and a counter reservation every 1,024 frames. At
100,000 erase cycles per sector, this stays far inside the endurance. The
other pre-erases add no erases.

The security-state journal (frame counters, rare rotations), APS-table and
Green Power journals are not pre-erased. Their rollovers are rare and still
erase in the store path.

## Product partitions

The only product built on this repository is the SONOFF Dongle-PMG24
network co-processor (`kufuchs1/pmg24_rust`, `products/pmg24/src/layout.rs`).
Its EFR32MG24A420F1536 has 1536 KiB of flash in 8 KiB pages; the
application takes `0x000000..0x158000` (no bootloader) and the NV journals
`0x158000..0x180000` (160 KiB) at the top of flash, so an SWD re-flash keeps
them. Every logical journal sector is a whole multiple of the 8 KiB page.

The linker script and the Rust partition wrappers independently assert the
same boundaries. The partitions of the removed products are in the history
at `09c8223`.

## Ownership

The board exposes the raw chip flash as one token. The product bounds it to
its partitions and constructs each journal (security state, Trust Center,
child table, APS tables, Green Power, settings) on its own partition; its
linker script keeps the same region out of the application image.

## Identity and reset order

Before resuming persisted state, compare it with the factory/device EUI-64.
If identity changed, clear incompatible membership before constructing a
running node.

A durable factory reset must:

1. stop new secured work;
2. commit a factory-new security record while preserving counter floors;
3. clear child, APS-table, and Trust Center journals;
4. preserve factory identity/calibration and bootloader/OTA regions;
5. reset or start fresh commissioning.

The committed factory-new security record is the cross-journal tombstone. If
power fails before it commits, the old commissioned record and all auxiliary
stores remain usable together. If power fails after it commits, startup sees
an uncommissioned device and clears every stale auxiliary store before fresh
steering or formation, including the same-extended-PAN-ID case.

OTA activation follows the same safety rule: checkpoint security before the
reset-causing activation call.

## Hardware status

Journal persistence on the EFR32MG24 is recorded with the PMG24 network
co-processor (`kufuchs1/pmg24_rust`). The hardware evidence of the removed
backends (nRF52, ESP32, EFR32MG1/MG21, TLSR8258, BL702, PHY62x2, CC2340) is
in the history at `09c8223`.

## Adding a backend

1. Implement `ReadNorFlash` and `NorFlash` in the chip HAL.
2. Expose the physical flash token from the board.
3. Bound it to product partitions.
4. reserve the same regions in the product linker layout;
5. construct the correct journal in the product;
6. pass the store to `node::Node`/the shared application.

Return controller failures. Never turn a failed erase/program/read-back into
success.
