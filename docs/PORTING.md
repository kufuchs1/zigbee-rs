# Adding a chip

This repository carries the portable Zigbee PRO stack and one chip, the
EFR32MG24. Everything else that upstream (`faronov/zigbee-rs`) supported was
removed in one commit after `09c8223`; that commit still has all of it, so a
removed backend comes back as a template with

```bash
git checkout 09c8223 -- <path>
```

and is then brought onto the current seams and conventions (below). Nothing
in the stack crates names a chip: the chip enters through the MAC backend,
the crypto provider, the time driver and the flash/NV adapters, and the
image (board, product, composition root) lives in the firmware repository.

## What a chip needs

1. **A HAL crate** (`<family>-hal/`, a workspace member, `no_std`): clocks,
   GPIO, timers, flash controller, the radio driver, and the entropy source.
   Die-specific items are gated on a chip feature; host builds compile the
   pure parts so their register maps and tables are unit-tested on the host
   (`#[cfg(all(target_arch = "arm", target_os = "none"))]` around the MMIO).
   `efr32s2-hal` is the model: one chip feature per die
   (`efr32mg24`, selected through a PA variant), crystal features, and the
   image features `rt` (vector table for `cortex-m-rt`'s `device`; the
   HAL's build script puts the chip's `device.x` on the linker's search
   path, so an image that takes the HAL through git needs no path into
   Cargo's checkout),
   `time-driver`, `isr-ack` and `usart0-host`.

2. **A MAC backend** in `zigbee-mac/src/<family>/`, behind the chip
   features:
   - implement `zigbee_mac::RadioPhy` (TX with CCA and ACK wait, receive,
     energy detect, address filter, Frame Pending source table, sleep/wake)
     and run it under the shared software MAC `SoftMacCore<Phy, Role, N>`;
     `EndDevice` and `Parent<..>` roles come with it, including
     `ParentMacDriver` for router/coordinator images. A radio with its own
     MAC (a coprocessor) implements `MacDriver` directly instead.
   - implement `PlatformServices` (monotonic microseconds, delay, entropy) and
     `zigbee_crypto::ForwardAesProvider` (the default is software AES; a
     hardware AES engine overrides `forward_cipher`, and its errors must
     surface, never fall back to software).
   - add the features to `zigbee-mac/Cargo.toml` in the pattern of
     `_efr32s2` / `efr32mg24`: a private family feature (`_<family>`) that
     pulls in the HAL and the Embassy primitives, and one public feature per
     chip that sets it plus the HAL's chip feature. Gate the module with the
     family feature in `zigbee-mac/src/lib.rs`.
   - the porting chapter of the book,
     [Porting a Radio to SoftMacCore](book/src/advanced/soft-mac-porting.md),
     describes the `RadioPhy` contract in detail.

3. **Crypto features** in `zigbee-crypto`: only if a hardware AES engine
   needs code there (upstream had per-chip `HardwareAes128` modules behind
   `tlsr8258`, `bl702` and `efr32mg1`); the known-answer vectors of the
   `kat` feature test an engine's host model.

4. **A time driver**: an `embassy-time-driver` implementation on a
   low-power timer that keeps running in the chip's sleep mode
   (`efr32s2-hal`'s `time-driver` feature on the SYSRTC is the model).

5. **Flash and NV adapters**: the persistent stores of `zigbee-runtime`
   (security journal, Trust Center store and stream, child store, APS tables,
   reporting, settings, Green Power) run on `embedded_storage::nor_flash::
   NorFlash` partitions. The HAL implements `NorFlash` for its flash
   controller (`efr32s2_hal::flash::Efr32s2Flash`, `FlashPartition`) with
   the controller's real erase and write granularity.

6. **A board and a product in the firmware repository** (for the PMG24:
   `kufuchs1/pmg24_rust`, `boards/` and `products/`): pins, crystal, PA,
   memory map, journals, identity and policy, and the composition root
   (`firmware/`), which depends on this repository as a git dependency.

7. **Checks**: add the chip's HAL host tests, its MAC backend's host tests
   and its target builds/Clippy to `ci/check.sh`, and the toolchain target to
   `rust-toolchain.toml`.

## Removed backends and HALs (paths at `09c8223`)

| chip | MAC backend (zigbee-mac) | HAL and other crates |
|---|---|---|
| ESP32-C6 / H2 / C5 | `zigbee-mac/src/esp/`, `src/esp_aes.rs`, `src/esp_identity.rs`, `src/esp_phy_track.rs`, `src/esp_rssi.rs`, `src/aes_kat.rs` | `vendor/esp-hal`, `vendor/esp-radio`, `vendor/esp-radio-0.18`, `esp32h2-sleep`, `esp-serial-stream` |
| nRF52840 / nRF52833 | `zigbee-mac/src/nrf/`, `src/nrf_aes.rs`, `src/nrf_ack.rs`, `src/nrf_fem.rs`, `src/fem.rs` (FEM policy) | embassy-nrf (crates.io) |
| BL702 | `zigbee-mac/src/bl702/` | `bl702-hal`; `zigbee-crypto/src/lib.rs` (`bl702` module) |
| CC2340R5 | `zigbee-mac/src/cc2340/`, `zigbee-mac/build.rs` (TI PHY tables) | `cc2340r5-hal` |
| CC26x2 / CC13x2 | `zigbee-mac/src/cc26x2/` | `cc26x2-hal` |
| EFR32MG1 (Series 1) | `zigbee-mac/src/efr32/` | `efr32mg1-hal`; `zigbee-crypto/src/lib.rs` (`efr32mg1` module); `tests/src/efr32mg1_pm_tests.rs` |
| EFR32MG21 / MG22 (Series 2) | `zigbee-mac/src/efr32s2/aes.rs` (xG22 CRYPTOACC) and the `efr32mg21`/`efr32mg22` items of `src/efr32s2/mod.rs` | `efr32s2-hal`: `src/radio/xg21.rs`, `src/radio/xg22.rs`, `src/crypto/`, `src/trng.rs`, `src/iadc.rs`, `link/efr32mg21`, `link/efr32mg22`, and every item gated on `efr32mg21`, `efr32mg22` or `not(feature = "efr32mg24")` |
| PHY6222 / PHY6252 | `zigbee-mac/src/phy6222/` | `phy6222-hal` |
| STM32WB55 | `zigbee-mac/src/stm32wb/` | `stm32wb-hal`, `vendor/embassy-stm32-wpan` |
| Telink TLSR8258 | `zigbee-mac/src/telink/` | `tlsr8258-hal`, `tlsr8258-rt`, `targets/` (tc32 target specs), `scripts/tlsr8258.sh`; `zigbee-crypto/src/lib.rs` (`tlsr8258` module); the `target_arch = "tc32"` variant of `await_in_place!` in `zigbee-runtime/src/lib.rs` and `apps/router/src/lib.rs` |

Also removed, all at `09c8223`: the device applications other than
`apps/router` (`apps/sensor-sed`, `apps/gpd`, `apps/ncp-coordinator`,
`apps/nrf-sensor`, `apps/stm32wb-router`, `apps/tlsr8258-sensor`), the ZRHP
host protocol (`zigbee-zrhp`), `boards/`, `products/`, `examples/`
(including the host `mock-*` examples), `bootloaders/`, `mcuboot-image`,
`tools/`, the web flasher (`docs/flasher`), the NCP release notes
(`docs/releases`), `.github/` (CI, site and release workflows), and the
book's chapters for those chips and images
(`docs/book/src/platform-guides/*.md`, `advanced/bootloader.md`,
`advanced/firmware-size.md`, `advanced/host-protocol.md`,
`advanced/radio-lab.md`, `getting-started/web-flasher.md`). The `timed-tx`
deadline helper the ESP PHY used (`transmit_with_deadline`) is in
`zigbee-mac/src/phy.rs` there.

For another EFR32 Series 2 die, restore its radio table module
(`git checkout 09c8223 -- efr32s2-hal/src/radio/xg2x.rs`) and take its
feature-gated items from the files at `09c8223`
(`git show 09c8223:efr32s2-hal/src/chip.rs`, `clock.rs`, `rtcc.rs`,
`vectors.rs`, ...; they are the items gated on `efr32mg21`, `efr32mg22` or
`not(feature = "efr32mg24")`). Add its chip feature to `efr32s2-hal` and
`zigbee-mac` (`efr32mg2x = ["_efr32s2", "efr32s2-hal/efr32mg2x"]`), give
every item gated on `efr32mg24` its variant for the new die, and widen the
single-chip `compile_error!` in `efr32s2-hal/src/lib.rs` to "exactly one".

## What the PMG24 prune removed (paths at `8b75a517`)

A second commit after `8b75a517` cut the stack down to what the PMG24
coordinator NCP (`kufuchs1/pmg24_rust`: `firmware/`, `crates/ncp-core`,
`crates/ezsp-ncp`, `crates/ncp-sim`) builds, runs and tests. `8b75a517` still
has all of it; restore a path with

```bash
git checkout 8b75a517 -- <path>
```

and re-add its feature, `mod` declaration and `ci/check.sh` lines from the
same commit (`git show 8b75a517:<crate>/Cargo.toml`).

Kept: the coordinator and Trust Center, the router functions including the
parent side (child table, indirect delivery), routing and source routes,
the Green Power proxy (Basic) and sink as the NCP uses them, every NV store
and the security journal, and the chip seams (`RadioPhy`/`MacDriver`,
`PlatformServices`, `ForwardAesProvider`, the time driver, the `NorFlash`
adapters). The child-side End Device role code that the router-app
frontends and the runtime tests still construct (`build()`,
`AlwaysOnEndDeviceApp`) is kept as well; the sleepy and polling features are
gone.

| removed | crate: feature | paths at `8b75a517` |
|---|---|---|
| the `zigbee` facade crate | — | `zigbee/` |
| sleepy End Device and End Device role features | `zigbee-aps`: `sleepy-end-device`; `zigbee-zdo`: `end-device`; `zigbee-bdb`: `end-device`, `sleepy-end-device`; `zigbee-runtime`: `end-device`, `sleepy-end-device` | the items gated on them in those crates |
| Finding & Binding (initiator and target) | `zigbee-bdb`: `finding-binding`, `finding-binding-target`; `zigbee-runtime`: the same | `zigbee-bdb/src/finding_binding.rs` |
| Touchlink | `zigbee-bdb`: `touchlink` | `zigbee-bdb/src/touchlink.rs`, `zigbee-zcl/src/clusters/touchlink.rs` |
| OTA client, transport and firmware writer | `zigbee-zcl`: `ota`; `zigbee-runtime`: `ota` | `zigbee-runtime/src/ota.rs`, `ota_transport.rs`, `firmware_writer.rs`, `zigbee-zcl/src/clusters/ota.rs`, `ota_image.rs`, `tests/src/ota_tests.rs`, `ota_policy_tests.rs` |
| runtime device profiles, templates and synthetic sensors | — | `zigbee-runtime/src/templates.rs`, `synthetic_sensor.rs`, `profile/{air_quality,dimmable_light,occupancy_light,on_off_light,plant_sensor,smart_plug,thermostat}.rs` (`profile/mod.rs` keeps the traits and `range_extender`) |
| ZCL clusters the NCP does not serve, transitions and floats | `zigbee-zcl`, `zigbee-bdb`, `zigbee-runtime`: `float32`, `float64`; `zigbee-zcl`: `green-power` | `zigbee-zcl/src/clusters/{alarms,analog_*,ballast_config,binary_*,carbon_dioxide,color_control,device_temp_config,diagnostics,door_lock,electrical,fan_control,flow_measurement,green_power,green_power_legacy,humidity,ias_ace,ias_wd,illuminance,illuminance_level,level_control,metering,multistate_input,occupancy,on_off_switch_config,pm25,power_config,pressure,soil_moisture,thermostat,thermostat_ui,time,window_covering}.rs`, `zigbee-zcl/src/transition.rs` (kept: Basic, Identify, Groups, Scenes, On/Off, Poll Control, IAS Zone, Temperature) |
| reduced-capacity graphs | `zigbee-zdo`, `zigbee-zcl`, `zigbee-runtime`: `constrained-memory`, `compact-single-endpoint`; `zigbee-runtime`: `legacy-nv` | the items gated on them |
| the GPD side of Green Power | `zigbee-gp`: `gpd` | `zigbee-gp/src/gpd.rs`, `zigbee-mac/src/gp_reply.rs` |
| GP proxy bidirectional/full mode and the translation table | `zigbee-gp`: `proxy-bidirectional`, `proxy-full`, `translation-table`, `compact-translation-table`; `zigbee-runtime` and `router-app`: `green-power-bidirectional`, `green-power-full-proxy`, `green-power-translation-table`, `green-power-pairing-search` | `zigbee-gp/src/translation_table.rs`, `config.rs`, `config/`, `sink/configuration.rs` (and its `tests.rs`), `zigbee-runtime/src/gp_store/translations.rs`, `src/green_power/{local_config,pairing_search,translation_tests,channel_request_tests,key_provisioning_tests}.rs` |
| `router-app` features without NCP use | `router-app`: `rejoin-request`, `green-power-channel-request`, `green-power-involve-tc`, `green-power-key-provisioning`, `green-power-sink-pairing-search` (and the GP features above) | `apps/router/Cargo.toml` |
| tracing and timed transmit | `zigbee-nwk`, `zigbee-aps`, `zigbee-bdb`, `zigbee-runtime`: `trace`; `zigbee-mac`: `timed-tx` | the items gated on them, with the `nwk_diag!`, `aps_diag!`, `bdb_diag!` and `rt_trace!` trace calls |
| cross-layer tests of removed code | — | `tests/src/integration_tests.rs` (it used the facade crate) and the cluster/template tests of `tests/src/` |
| book chapters | — | `docs/book/src/zcl-clusters/{lighting,hvac,smart-energy}.md`, `advanced/ota.md`, `advanced/power.md`, and the removed sections of `zcl-clusters/closures-security.md` (now `security.md`), `general.md`, `measurement.md` and `core-concepts/bdb.md` |

The `runtime` features `green-power-channel-request`,
`green-power-involve-tc`, `green-power-key-provisioning`,
`green-power-app-description` and `green-power-sink-pairing-search` stay:
the NCP enables them for its sink.

## Bringing restored code onto the conventions

The repository follows the conventions of `kufuchs1/nrf-ble` and
`kufuchs1/nrf-ll`:

- nightly toolchain (`rust-toolchain.toml`; add the chip's target), the
  shared `rustfmt.toml` (`cargo fmt --all`), host builds by default
  (`.cargo/config.toml`, `target = "host-tuple"`), target builds with
  `--target`;
- the lint table in `[workspace.lints]` of the root `Cargo.toml`. A package
  opts in with `[lints] workspace = true` once it is clean, and its
  `check-cfg` declarations then move to `build.rs`
  (`cargo::rustc-check-cfg`). Lints are fixed in the code; an
  `#[expect(clippy::…, reason = "…")]` goes only on the smallest item, with a
  precise reason, where a real fix is impossible (register layout, FFI or
  linker contract, vendor ABI). Never `#[allow]`;
- every external crate from its upstream git `main`/`master` branch,
  declared once in `[workspace.dependencies]` of the root `Cargo.toml`
  (members use `{ workspace = true }`), never a crates.io version. The
  root `[patch.crates-io]` table points every transitive copy at the same
  git sources (one Embassy, one `embassy-time`); a chip's HAL (for example
  `embassy-nrf` or `esp-hal`) and the crates it pulls in get their entries
  there too. A restored manifest's crates.io requirements are converted to
  this, and code that used an older release is adapted to the API on
  `main`. Only crates whose upstream branch has moved to an incompatible
  major version stay on crates.io (the root `Cargo.toml` lists them);
- no cfg, feature or optional dependency that serves no code in the tree;
- vendor SDK code (Silicon Labs MSLA, TI, Espressif, Nordic, ...) is never
  copied: register addresses and values are facts taken from headers and
  register dumps;
- every check the chip needs goes into `ci/check.sh`, which must pass.
