# Quick Start

The stack is host-tested: every layer runs on the host against the mock MAC
(`zigbee-mac` feature `mock`), so no radio board is needed to work on it.

## Prerequisites

```bash
git clone https://github.com/kufuchs1/zigbee-rs.git
cd zigbee-rs
```

`rust-toolchain.toml` selects nightly with the `thumbv8m.main-none-eabihf`
target, clippy, rustfmt, rust-src and llvm-tools; `.cargo/config.toml` builds
for the host by default.

## Run the tests

```bash
ci/check.sh                       # the whole matrix
cargo test -p zigbee-runtime --features router
cargo test -p router-app --all-features
cargo test -p zigbee-tests
```

Test each package with its own feature set (`-p`, one package per command):
Cargo unifies the features of every package a command selects, which would
give the end-device tests the coordinator's tables.

## Check the EFR32MG24 support

```bash
cargo test -p efr32s2-hal --features efr32mg24-pa20,hfxo-38m4hz,usart0-host
cargo clippy -p efr32s2-hal --target thumbv8m.main-none-eabihf \
    --features efr32mg24-pa20,hfxo-38m4hz,rt,time-driver,isr-ack,usart0-host
cargo clippy -p zigbee-mac --target thumbv8m.main-none-eabihf \
    --features efr32mg24,pan-coordinator,ncp-capacity,efr32s2-hal/efr32mg24-pa20,efr32s2-hal/hfxo-38m4hz
```

Firmware images are not built here: the SONOFF Dongle-PMG24 coordinator
image lives in `kufuchs1/pmg24_rust`, which depends on this repository.
A successful build is not a hardware-support claim; read the
[EFR32MG24 guide](../platform-guides/efr32.md) for what was validated.
