# Build and validation

This file records the build and check commands for `main`. A successful
build proves compilation, linking, and the checks named below.
It does not prove radio timing, flash
durability or sleep current on hardware.

Validation terms in this file are strict:

- **protocol implementation** means the code path exists and unsupported
  capabilities fail explicitly;
- **host-tested** means portable state-machine or wire behavior passed host
  tests;
- **cross-compiled/build-tested** means the named target image and its
  layout/symbol checks passed;
- **exact-image HIL/packet capture** means that exact byte image was flashed
  and observed on hardware or over the air;
- **certified** means an external Zigbee certification result.

The project targets Zigbee Core R22 (`05-3474-22`) and BDB 3.0.1
(`16-02828-012`). BDB 3.1 is R23-or-newer future guidance. Nothing in this
file is a certification claim.

## Toolchain

`rust-toolchain.toml`: nightly with the `thumbv8m.main-none-eabihf` target
and the components clippy, rustfmt, rust-src and llvm-tools.
`.cargo/config.toml` builds for the host (`target = "host-tuple"`); target
builds pass `--target thumbv8m.main-none-eabihf`.

## Dependencies

Every external crate comes from its upstream git `main`/`master` branch
(`[workspace.dependencies]` in the root `Cargo.toml`), and
`[patch.crates-io]` there makes every transitive copy resolve to the same
git sources: one Embassy (`embassy-time`, `embassy-time-driver`,
`embassy-time-queue-utils`, `embassy-futures`), one `heapless`, one
`critical-section`, the RustCrypto `aes`/`cipher` stack.

As in nrf-ble and nrf-ll, the repository commits no `Cargo.lock`
(`.gitignore` lists it): a fresh checkout resolves the newest commit of
every branch, and the local, ignored `Cargo.lock` keeps what it resolved
until `cargo update` moves it to the branches' current heads. Builds
therefore follow upstream; `ci/check.sh` (which does not run `cargo update`
itself, like nrf-ll's) shows whether an upstream change needs the code
adapted. Run `cargo update` before the matrix to check against the current
heads.

## The check matrix

```bash
ci/check.sh
```

It prints one `ok`/`FAIL` line per step and exits non-zero on a failure:

- **host tests**, one package per command in its own feature graph: every
  stack crate without features, as a router (`router`, `green-power`), with
  all features, and with the coordinator NCP feature
  sets of `kufuchs1/pmg24_rust` (`zigbee-runtime`
  `centralized-tclk,trust-center,global-aps-counter,host-passthrough,`
  `ncp-capacity,green-power-ncp` and the further `green-power-*` and
  `journal-pre-erase` features of `crates/ncp-core`; `router-app`
  `centralized-tclk,global-aps-counter,ncp-capacity,green-power-sink`);
- **EFR32MG24 HAL host tests** (`efr32s2-hal`): both PA variants
  (`efr32mg24-pa10`, `efr32mg24-pa20`), both crystals (`hfxo-39mhz`,
  `hfxo-38m4hz`), `isr-ack` and `usart0-host` (register maps, radio tables,
  SE mailbox framing, host UART rings, Imm-Ack decisions);
- **MAC backend host tests** (`zigbee-mac --features efr32mg24,...
  --lib efr32s2`);
- **target builds** on `thumbv8m.main-none-eabihf`: the HAL with the
  PMG24 image features (`efr32mg24-pa20,hfxo-38m4hz,rt,time-driver,`
  `isr-ack,usart0-host`), the MAC backend (`efr32mg24,pan-coordinator,`
  `ncp-capacity`), the runtime and router-app with the NCP features, and a
  router graph;
- **the RAIL run-time opt-outs** of the HAL, in two combined sets and alone
  where they interact: `gsdk450-agc`, `rail-runtime-off`, `peak-cca`,
  `no-pga-cal`, `no-temp-restart` (`RAIL_OFF_A`), `keep-lpmodedis`,
  `no-hfxo-tx`, `fixed-lo-delay` (`RAIL_OFF_B`), host-tested and linted;
- **the GBL packager** (`efr32-gbl`): its tests, and the stock SONOFF
  Dongle-M GBL (pinned by commit and SHA-256, downloaded once or named by
  `EFR32_GBL_STOCK_DONGLE_M`), which the writer must reproduce byte for byte
  and whose application must pass the start-up check; without the file the
  step is skipped with a note;
- **Clippy** over the same graphs on the host and the target, with no `-D`
  flag: every package opts into the workspace lint table (`[lints]
  workspace = true`), whose `warnings = "deny"` makes any lint an error, so
  each step applies the owner's full table;
- `cargo fmt --all --check` and `cargo doc --no-deps` (with the HAL and
  the MAC backend documented under the image features).

Do not test several packages in one command (`cargo test -p a -p b`,
`--workspace` with features): Cargo unifies the features of every selected
package, so the NCP-only runtime features (`global-aps-counter`,
`host-passthrough`) would reach the default and router graphs and hide
a graph that does not build on its own. `efr32s2-hal` is a workspace member
but not a default member, since it needs a chip feature.

## Firmware images

Images are not built in this repository. The SONOFF Dongle-PMG24
coordinator NCP (`kufuchs1/pmg24_rust`, `firmware/`) depends on these
crates and builds its image with its own resolution, release profile and
layout checks.

## Documentation

```bash
cargo install mdbook
mdbook build docs/book
```
