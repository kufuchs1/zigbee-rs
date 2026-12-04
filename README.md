# zigbee-rs

Heap-free, `no_std`, pure-Rust Zigbee PRO stack, trimmed to the portable
stack and the Silicon Labs EFR32MG24.

This repository is derived from
[faronov/zigbee-rs](https://github.com/faronov/zigbee-rs) (MIT OR
Apache-2.0); its full history up to commit `09c8223` is kept. Upstream
supports many radios; this repository keeps only what the SONOFF
Dongle-PMG24 coordinator (EFR32MG24A420F1536IM48, firmware in
`kufuchs1/pmg24_rust`) builds on, and stays ready for another chip: the MAC,
crypto, time and flash seams are unchanged, and
[docs/PORTING.md](docs/PORTING.md) lists every removed backend with its path
at `09c8223` and what a new chip needs.

A second prune after `8b75a517` removed the stack features the PMG24 NCP
does not enable: the sleepy End Device features, Finding & Binding,
Touchlink, the OTA client, the runtime device profiles and templates, the ZCL
clusters it does not serve, the GPD side and the bidirectional/translation
parts of Green Power, and the `zigbee` facade crate.
[docs/PORTING.md](docs/PORTING.md#what-the-pmg24-prune-removed-paths-at-8b75a517)
lists them; `git checkout 8b75a517 -- <path>` restores any of them.

The normative target is Zigbee Core R22 (`05-3474-22`) with BDB 3.0.1
(`16-02828-012`). Passing host/build matrices is not a certification claim.

## Contents

```text
zigbee-types     addresses, PAN/channel types, shared helpers
zigbee-crypto    AES-128 (software default, hardware provider seam), CCM*, MMO
zigbee-mac       MacDriver/RadioPhy traits, the software MAC (SoftMacCore),
                 the mock MAC (`mock`), the EFR32MG24 backend (`efr32mg24`)
zigbee-nwk       NWK: formation, join, routing, security
zigbee-aps       APS: security, binding, groups, fragmentation
zigbee-zdo       ZDO/ZDP
zigbee-bdb       BDB commissioning (formation, steering, TCLK exchange)
zigbee-zcl       ZCL foundation, reporting and the clusters the NCP serves
zigbee-gp        Green Power proxy (Basic) and sink
zigbee-runtime   node::Node: event loop, Trust Center, persistent stores
apps/router      router-app: always-on ED, router and coordinator lifecycles
tests            cross-layer host tests
efr32s2-hal      EFR32 Series 2 HAL (EFR32MG24 variant), pure-Rust radio
tools/efr32-gbl  GBL3 writer/reader and Gecko-bootloader application packager
```

The protocol path:

```text
router-app (or your own application)
        |
zigbee-runtime::node::Node
        |
BDB -> ZCL/ZDO -> APS -> NWK -> MAC
        |
MAC backend (zigbee-mac::efr32s2 on efr32s2-hal; mock::Mac on the host)
```

Boards, products and firmware images are not here: they live in the
firmware repository and compose these crates.

`tools/efr32-gbl` (host only) packages an application ELF for a resident
Gecko bootloader: a plain, unsigned GBL3 whose program data must start at
the application space and stay out of the NV window above it, with vector
word 13 pointing at the single `ApplicationProperties_t` (in the GBL and in
a copy of the ELF), and an optional Nabu Casa metadata record (version 2,
read by `universal-silabs-flasher`). `efr32-gbl parse <GBL>` checks a file
against the bootloader's start-up rules; `efr32-gbl clear` writes a GBL that
only erases a range above the bootloader. Its writer matches Simplicity
Commander byte for byte (golden files in `tools/efr32-gbl/fixtures`).

## Router and coordinator applications

The shared router application exposes role-safe frontends:

| frontend | runtime role | child capability | permitted startup |
|---|---|---|---|
| `AlwaysOnEndDeviceApp` | `EndDevice` | none | steering/resume only |
| `RelayRouterApp` | `RelayRouter` | `NoChildren` | steering/resume only |
| `ParentRouterApp` | `Router` | `PersistentChildren` | steering/resume only |
| `DistributedRouterApp` | `Router` | `PersistentChildren` | distributed formation or persisted-PAN restart |
| `CoordinatorApp` | `Router` | `PersistentChildren` | formation or persisted-PAN restart |
| `TrustCenterCoordinatorApp` | `Router` | `PersistentChildren` plus durable TC devices | centralized formation/restart and TC transaction recovery |

```rust,ignore
let node = node::Node::new(&mut device, &mut security_store, &mut profile);
let mut end_device = AlwaysOnEndDeviceApp::new(
    node,
    &product::policy::ALWAYS_ON_END_DEVICE_POLICY,
    RouterParts::new(status, supervisor, diagnostics),
)?;

end_device.initialize().await?;
let events = end_device.step().await?;
```

`AlwaysOnEndDeviceApp` requires only `MacDriver`. Every frontend that
advertises `DeviceType::Router` requires both the `router` feature and
`ParentMacDriver`; a backend without parent-side association and
indirect-delivery primitives cannot construct one. Of the in-tree MACs, the
shared `SoftMacCore<_, Parent<..>>` (the EFR32 Series 2 `efr32s2::RouterMac`)
and the host-only `mock::Mac` implement `ParentMacDriver`; with the
`pan-coordinator` feature the soft MAC also starts a PAN as its coordinator,
which the PMG24 NCP's `TrustCenterCoordinatorApp` uses. `router-app` has no
router features by default: parent/distributed/coordinator products enable
its router support explicitly, while End Device products compile without
route, parent, or child-table capacities.

`DistributedRouterApp` additionally requires a product-certified distributed
global link key before initialization; the public BDB test key is not a
production default.

All six frontends provide finite `initialize()` and `step()` operations plus
the infinite `run()` convenience wrapper.

After a Leave without rejoin, joining frontends stay factory-new and wait for
`request_commissioning()` (normally a button press; ignored while joined)
instead of searching again. See
[the router guide](docs/book/src/advanced/coordinator-router.md#leave-and-the-commissioning-button).

## Feature boundaries

- `centralized-tclk` and `distributed-security` are orthogonal security
  capabilities; products that provision no distributed key may disable the
  latter.
- `router` adds the parent side (child table, indirect delivery) and
  routing; `trust-center` the centralized Trust Center; `ncp-capacity`
  (`ncp-capacity-compact`) the coordinator NCP's table sizes.
- `application-link-key-installation` is an optional product capability. It is
  enabled only when the composition also owns durable APS-table storage;
  `NoApsTables` rejects installation rather than accepting a volatile key.

## Why the configuration is static

There is no devicetree, Kconfig, heap allocator, runtime hardware discovery,
or broad “platform” god trait in the embedded application path.

- Rust board/product types encode wiring, identity, layout, and policy.
- Cargo features select genuinely alternative hardware or image variants.
- Narrow traits describe one capability at a time.
- Concrete generic types preserve ownership and let the linker remove unused
  peripherals, status behavior, parent support, and diagnostics.
- `heapless` and fixed-capacity tables bound memory use.

Public application composition uses no trait objects or allocation.
`zigbee-runtime` has one tightly scoped internal
`Pin<&mut dyn Future<...>>` outlining path used to control code size; it does
not allocate and is not a platform abstraction.

## Building and checking

`rust-toolchain.toml` selects nightly (target `thumbv8m.main-none-eabihf`,
components clippy, rustfmt, rust-src, llvm-tools); `.cargo/config.toml`
builds for the host. The whole matrix:

```bash
ci/check.sh
```

[BUILD.md](BUILD.md) lists the feature sets and what each check covers.

## Documentation

- [Adding a chip](docs/PORTING.md)
- [Build and validation](BUILD.md)
- [Book source and navigation](docs/book/src/SUMMARY.md)
  (`mdbook build docs/book`)
- [EFR32MG24 guide](docs/book/src/platform-guides/efr32.md)
- [API map](docs/book/src/reference/api.md)
- [R22 / BDB implementation status](docs/book/src/reference/conformance.md)
- [Coordinator and router roles](docs/book/src/advanced/coordinator-router.md)

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option, as upstream `faronov/zigbee-rs`
declares for every crate. Copyright the zigbee-rs authors.
