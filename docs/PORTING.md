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
