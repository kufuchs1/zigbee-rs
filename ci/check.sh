#!/usr/bin/env bash
# The full check matrix: the stack's host tests in each package's own feature
# graph (the minimal graphs, router, Trust Center, the coordinator NCP of
# kufuchs1/pmg24_rust), the EFR32MG24 HAL and MAC backend on the host and on
# thumbv8m.main-none-eabihf, the GBL packager, Clippy, formatting and docs.
#
# One package per cargo command: Cargo unifies the features of every package
# a command selects, so a combined run would give the router tests the
# NCP-only runtime features (global-aps-counter, host-passthrough) and hide a
# graph that does not build on its own.
#
# Every package takes the owner's lint table from the workspace through its
# manifest ([lints] workspace = true); Clippy runs once per package in
# OPTED_IN and again for the HAL's chip feature sets and the image target
# (and on the QEMU MPU test image, which only builds for it).
# Like nrf-ll's ci/check.sh, it does not run `cargo update`: the repository
# commits no Cargo.lock, so a fresh checkout (CI) resolves the newest commit
# of every dependency's branch, and a local, git-ignored Cargo.lock keeps
# what it resolved until `cargo update` (BUILD.md, "Dependencies").
#
# Exits non-zero if any step fails; prints one line per step.
set -u
cd "$(dirname "$0")/.."
FAILED=0
LOG="${TMPDIR:-/tmp}/zigbee-rs-check.log"
run() {
    if "$@" >"$LOG" 2>&1; then
        echo "ok    $*"
    else
        echo "FAIL  $*"
        tail -40 "$LOG"
        FAILED=1
    fi
}
THUMB=thumbv8m.main-none-eabihf

# Feature sets of the PMG24 coordinator NCP (kufuchs1/pmg24_rust,
# crates/ncp-core and firmware/Cargo.toml), with the coordinator policies
# ncp-core enables on zigbee-aps (`adaptive-policy`, which takes zigbee-nwk's).
NCP_RUNTIME=centralized-tclk,trust-center,global-aps-counter,host-passthrough,ncp-capacity,green-power-ncp,green-power-bidirectional,zigbee-aps/adaptive-policy
NCP_RUNTIME_ALL=$NCP_RUNTIME,green-power-channel-request,green-power-involve-tc,green-power-key-provisioning,green-power-app-description,green-power-sink-pairing-search,journal-pre-erase
NCP_ROUTER=centralized-tclk,global-aps-counter,ncp-capacity,green-power-sink,zigbee-aps/adaptive-policy
# The EFR32MG24 as on the SONOFF Dongle-PMG24: 20 dBm PA, 38.4 MHz HFXO. The
# image sets the time driver's tick rate (the RTCC's 32 768 Hz).
TICK=embassy-time-driver/tick-hz-32_768
HAL_IMAGE=efr32mg24-pa20,hfxo-38m4hz,rt,time-driver,isr-ack,usart0-host,$TICK
MAC_IMAGE=efr32mg24,pan-coordinator,ncp-capacity,efr32s2-hal/efr32mg24-pa20,efr32s2-hal/hfxo-38m4hz

# ---- The default members together (what `cargo test` runs) ----------------
run cargo test

# ---- Each stack crate in its own feature graph -----------------------------
run cargo test -p zigbee-types
run cargo test -p zigbee-crypto
run cargo test -p zigbee-crypto --features kat
run cargo test -p zigbee-mac --features mock
run cargo test -p zigbee-mac --features green-power,mock --lib
run cargo test -p zigbee-mac --features pan-coordinator,rx-retransmission-filter --lib
run cargo test -p zigbee-mac --features rx-rssi,mock --lib
run cargo test -p zigbee-mac --features timed-tx,green-power,mock --lib
run cargo test -p zigbee-nwk
run cargo test -p zigbee-nwk --features router,ncp-capacity
run cargo test -p zigbee-nwk --features router,green-power
run cargo test -p zigbee-nwk --features router,host-passthrough
run cargo test -p zigbee-nwk --features router,adaptive-indirect
run cargo test -p zigbee-nwk --features router,adaptive-policy
run cargo test -p zigbee-nwk --features router,ncp-capacity,adaptive-policy
run cargo test -p zigbee-aps
run cargo test -p zigbee-aps --features ncp-capacity
run cargo test -p zigbee-aps --features adaptive-policy
run cargo test -p zigbee-aps --all-features
run cargo test -p zigbee-zdo
run cargo test -p zigbee-zdo --features router
run cargo test -p zigbee-zdo --features router,host-passthrough
run cargo test -p zigbee-bdb
run cargo test -p zigbee-bdb --no-default-features
run cargo test -p zigbee-bdb --no-default-features --features formation
run cargo test -p zigbee-bdb --features ncp-capacity
run cargo test -p zigbee-bdb --all-features
run cargo test -p zigbee-zcl
run cargo test -p zigbee-gp
run cargo test -p zigbee-gp --no-default-features
run cargo test -p zigbee-gp --features sink
run cargo test -p zigbee-gp --features proxy-bidirectional
run cargo test -p zigbee-gp --all-features
run cargo test -p zigbee-runtime
run cargo test -p zigbee-runtime --no-default-features
run cargo test -p zigbee-runtime --features router
run cargo test -p zigbee-runtime --features ncp-capacity,green-power-ncp,host-passthrough
run cargo test -p zigbee-runtime --no-default-features --features "$NCP_RUNTIME_ALL"
run cargo test -p zigbee-runtime --no-default-features --features "$NCP_RUNTIME_ALL,ncp-capacity-compact"
run cargo test -p zigbee-runtime --all-features
run cargo test -p router-app
run cargo test -p router-app --no-default-features --test production_graph
run cargo test -p router-app --no-default-features --features "$NCP_ROUTER"
run cargo test -p router-app --all-features
run cargo test -p zigbee-tests
run cargo test -p zigbee-tests --all-features

# ---- The GBL packager of the Gecko-bootloader images ----------------------
run cargo test -p efr32-gbl
# The stock SONOFF Dongle-M GBL (not redistributed; pinned by commit and
# SHA-256): the writer must reproduce it byte for byte and its application
# must pass the start-up check ours pass. EFR32_GBL_STOCK_DONGLE_M names a
# local copy; without it the pinned file is downloaded once into the target
# directory. A failed download only notes the skip; a different file or a
# failed test fails.
STOCK_SHA256=44b81c1ecf81032b98d625388ae44c10d7c8a6abd1dcea10b2e2d934d7a311fa
STOCK_URL=https://raw.githubusercontent.com/iHost-Open-Source-Project/hassio-ihost-sonoff-dongle-flasher/136ab2fe736a1e5e9c880c2334d2c95adf1e2f25/firmware-build/donglem_mg24_zigbee_stable_1.0.0_115200_7.4.5.gbl
STOCK_TEST=gbl::tests::stock_dongle_m_gbl_round_trips_and_passes_the_start_up_check
STOCK="${EFR32_GBL_STOCK_DONGLE_M:-}"
if [ -z "$STOCK" ]; then
    STOCK_DIR="${CARGO_TARGET_DIR:-target}/stock-gbl"
    STOCK="$STOCK_DIR/donglem-stock-7.4.5.gbl"
    mkdir -p "$STOCK_DIR"
    if [ ! -s "$STOCK" ]; then
        if curl -fsSL --retry 3 -o "$STOCK.part" "$STOCK_URL" 2>/dev/null; then
            mv "$STOCK.part" "$STOCK"
        else
            rm -f "$STOCK.part"
            STOCK=""
        fi
    fi
fi
# The pinned test, which must run (not return early) and pass.
stock_gbl_test() {
    EFR32_GBL_STOCK_DONGLE_M="$1" cargo test -p efr32-gbl --lib -- --exact "$STOCK_TEST" 2>&1 \
        | tee /dev/stderr | grep -q "test result: ok. 1 passed" \
        && cargo run --quiet -p efr32-gbl -- parse "$1" | grep -q "program 0x08006000..0x08043754"
}
# The test runs in the package's directory (tools/efr32-gbl): it gets an
# absolute path, whatever the variable or CARGO_TARGET_DIR held.
if [ -n "$STOCK" ] && [ -e "$STOCK" ]; then
    STOCK="$(realpath "$STOCK")"
fi
if [ -n "$STOCK" ]; then
    run sh -c "echo '$STOCK_SHA256  $STOCK' | sha256sum -c -"
    run stock_gbl_test "$STOCK"
else
    echo "note  stock Dongle-M GBL not available (set EFR32_GBL_STOCK_DONGLE_M or allow raw.githubusercontent.com): its round trip is skipped"
fi

# ---- EFR32MG24: HAL host tests (register maps, radio tables, SE framing) ---
# RAIL_OFF_*: the opt-outs of the RAIL run-time behaviours, alone and all.
RAIL_OFF_A=efr32mg24-pa20,isr-ack,peak-cca,no-pga-cal,no-temp-restart
RAIL_OFF_B=efr32mg24-pa20,hfxo-38m4hz,keep-lpmodedis,no-hfxo-tx,fixed-lo-delay
# `uart-tx-irq`: the A/B fallback of the host link's LDMA transmitter;
# `link-model`: the transmitter's model a product's host tests drive.
for set in efr32mg24-pa20,hfxo-38m4hz,usart0-host efr32mg24-pa20,gsdk450-agc efr32mg24-pa20,isr-ack \
    efr32mg24-pa20,hfxo-39mhz $RAIL_OFF_A $RAIL_OFF_B efr32mg24-pa20,gsdk450-agc,rail-runtime-off \
    efr32mg24-pa10,hfxo-39mhz,usart0-host efr32mg24-pa10,hfxo-39mhz,isr-ack "$HAL_IMAGE" \
    efr32mg24-pa20,hfxo-38m4hz,uart-tx-irq efr32mg24-pa20,hfxo-38m4hz,link-model; do
    run cargo test -p efr32s2-hal --features "$set"
done
# The MAC backend's host tests: ACK filter, error mapping, SE TRNG errors,
# radio supervision, the AES engine's selection (and `soft-aes`, the A/B
# opt-out of the RADIOAES).
for pa in pa20 pa10; do
    run cargo test -p zigbee-mac --features "efr32mg24,efr32s2-hal/efr32mg24-$pa" --lib efr32s2
done
run cargo test -p zigbee-mac --features "efr32mg24,soft-aes,efr32s2-hal/efr32mg24-pa20" --lib efr32s2

# ---- EFR32MG24 on the target ----------------------------------------------
run cargo build -p efr32s2-hal --target $THUMB --features "$HAL_IMAGE"
run cargo build -p efr32s2-hal --target $THUMB --features "$HAL_IMAGE,uart-tx-irq"
run cargo build -p efr32s2-hal --target $THUMB --features "$HAL_IMAGE,flash-isr"
run cargo build -p efr32s2-hal --target $THUMB --features efr32mg24-pa10,hfxo-39mhz,rt,time-driver,isr-ack,$TICK
run cargo build -p zigbee-mac --target $THUMB --features "$MAC_IMAGE"
run cargo build -p zigbee-mac --target $THUMB --features "$MAC_IMAGE,rx-retransmission-filter,rx-rssi"
run cargo build -p zigbee-mac --target $THUMB --features "$MAC_IMAGE,soft-aes"
run cargo build -p zigbee-runtime --target $THUMB --no-default-features --features "$NCP_RUNTIME_ALL"
run cargo build -p router-app --target $THUMB --no-default-features --features "$NCP_ROUTER"
run cargo build -p router-app --target $THUMB --features router,green-power

# ---- The MPU protection on a Cortex-M33 (QEMU mps2-an505) -----------------
# The HAL's start-up copy, RAM handlers and MPU regions (efr32s2_hal::mpu) on
# QEMU's Cortex-M33, whose MPU is the EFR32MG24's PMSAv8 one: writes to the
# RAM code, the vector copy and flash fault, code in data RAM does not run,
# the RAM handler still does. Without qemu-system-arm the image is only
# built.
run cargo clippy -p efr32s2-qemu-mpu --release --target $THUMB
run cargo build -p efr32s2-qemu-mpu --release --target $THUMB
if command -v qemu-system-arm >/dev/null 2>&1; then
    QEMU_MPU="${CARGO_TARGET_DIR:-target}/$THUMB/release/efr32s2-qemu-mpu"
    run timeout 120 qemu-system-arm -machine mps2-an505 -cpu cortex-m33 -nographic -monitor none -serial none \
        -semihosting-config enable=on,target=native -kernel "$QEMU_MPU"
else
    echo "note  qemu-system-arm not installed: the MPU test image is built, not run (apt-get install qemu-system-arm)"
fi

# ---- Clippy ---------------------------------------------------------------
# Every workspace package; each takes the owner's lint table ([lints] workspace = true).
OPTED_IN=(zigbee-types zigbee-crypto zigbee-mac zigbee-nwk zigbee-aps zigbee-zdo zigbee-bdb zigbee-zcl zigbee-gp zigbee-tests router-app zigbee-runtime efr32s2-hal efr32-gbl)
for package in "${OPTED_IN[@]}"; do
    # The HAL needs exactly one chip feature; its feature sets follow below.
    [ "$package" = efr32s2-hal ] && continue
    run cargo clippy -p "$package" --all-targets
done
# The opted-in packages' other feature sets and the image target.
for set in efr32mg24-pa20,hfxo-38m4hz,usart0-host efr32mg24-pa20,gsdk450-agc efr32mg24-pa20,isr-ack \
    efr32mg24-pa20,hfxo-39mhz $RAIL_OFF_A $RAIL_OFF_B efr32mg24-pa20,gsdk450-agc,rail-runtime-off \
    efr32mg24-pa10,hfxo-39mhz,usart0-host efr32mg24-pa10,hfxo-39mhz,isr-ack "$HAL_IMAGE" \
    efr32mg24-pa20,hfxo-38m4hz,usart0-host,isr-ack efr32mg24-pa10,hfxo-39mhz efr32mg24-pa20,hfxo-38m4hz,uart-tx-irq \
    efr32mg24-pa20,hfxo-38m4hz,link-model efr32mg24-pa20,hfxo-38m4hz,link-model,uart-tx-irq; do
    run cargo clippy -p efr32s2-hal --all-targets --features "$set"
done
run cargo clippy -p efr32s2-hal --target $THUMB --features "$HAL_IMAGE"
run cargo clippy -p efr32s2-hal --target $THUMB --features "$HAL_IMAGE,gsdk450-agc"
run cargo clippy -p efr32s2-hal --target $THUMB --features "$HAL_IMAGE,uart-tx-irq"
run cargo clippy -p efr32s2-hal --target $THUMB --features "$HAL_IMAGE,flash-isr"
run cargo clippy -p efr32s2-hal --target $THUMB --features "$HAL_IMAGE,rail-runtime-off"
run cargo clippy -p efr32s2-hal --target $THUMB --features "$HAL_IMAGE,gsdk450-agc,rail-runtime-off"
run cargo clippy -p efr32s2-hal --target $THUMB --features efr32mg24-pa10,hfxo-39mhz,rt,time-driver,isr-ack,$TICK
run cargo clippy -p zigbee-crypto --all-targets --features kat
run cargo clippy -p zigbee-crypto --target $THUMB
run cargo clippy -p zigbee-mac --all-targets --features mock
run cargo clippy -p zigbee-mac --all-targets --features green-power,mock
run cargo clippy -p zigbee-mac --all-targets --features timed-tx,green-power,mock
run cargo clippy -p zigbee-mac --all-targets --features pan-coordinator,ncp-capacity,rx-retransmission-filter,rx-rssi,mock
run cargo clippy -p zigbee-mac --all-targets --features efr32mg24,efr32s2-hal/efr32mg24-pa20
run cargo clippy -p zigbee-mac --all-targets --features efr32mg24,soft-aes,efr32s2-hal/efr32mg24-pa20
run cargo clippy -p zigbee-mac --target $THUMB --features "$MAC_IMAGE,soft-aes"
run cargo clippy -p zigbee-mac --target $THUMB --features "$MAC_IMAGE"
run cargo clippy -p zigbee-mac --target $THUMB --features "$MAC_IMAGE,rx-retransmission-filter,rx-rssi"
for set in router,ncp-capacity router,green-power router,host-passthrough router,adaptive-indirect router,adaptive-policy; do
    run cargo clippy -p zigbee-nwk --all-targets --features "$set"
done
run cargo clippy -p zigbee-nwk --all-targets --all-features
run cargo clippy -p zigbee-nwk --target $THUMB --features router,ncp-capacity
run cargo clippy -p zigbee-nwk --target $THUMB --features router,ncp-capacity,adaptive-policy
run cargo clippy -p zigbee-nwk --all-targets --features router,ncp-capacity,adaptive-policy
for set in fragmentation ncp-capacity router,green-power host-passthrough adaptive-indirect adaptive-policy; do
    run cargo clippy -p zigbee-aps --all-targets --features "$set"
done
run cargo clippy -p zigbee-aps --all-targets --all-features
run cargo clippy -p zigbee-aps --target $THUMB --features ncp-capacity,global-aps-counter,host-passthrough
run cargo clippy -p zigbee-aps --target $THUMB --features ncp-capacity,global-aps-counter,host-passthrough,adaptive-policy
for set in router router,host-passthrough; do
    run cargo clippy -p zigbee-zdo --all-targets --features "$set"
done
run cargo clippy -p zigbee-zdo --target $THUMB --features router,host-passthrough
run cargo clippy -p zigbee-bdb --all-targets --no-default-features
run cargo clippy -p zigbee-bdb --all-targets --no-default-features --features formation
run cargo clippy -p zigbee-bdb --all-targets --features ncp-capacity
run cargo clippy -p zigbee-bdb --all-targets --features trust-center
run cargo clippy -p zigbee-bdb --target $THUMB --features trust-center
run cargo clippy -p zigbee-bdb --all-targets --all-features
run cargo clippy -p zigbee-zcl --target $THUMB
run cargo clippy -p zigbee-gp --all-targets --no-default-features
for set in proxy proxy-bidirectional sink channel-request involve-tc key-provisioning app-description pairing-search; do
    run cargo clippy -p zigbee-gp --all-targets --features "$set"
done
run cargo clippy -p zigbee-gp --all-targets --all-features
run cargo clippy -p zigbee-gp --target $THUMB --all-features
run cargo clippy -p zigbee-tests --all-targets --all-features
run cargo clippy -p router-app --all-targets --no-default-features
run cargo clippy -p router-app --all-targets --no-default-features --features "$NCP_ROUTER"
for set in router router,green-power; do
    run cargo clippy -p router-app --all-targets --features "$set"
done
run cargo clippy -p router-app --all-targets --all-features
run cargo clippy -p router-app --target $THUMB --no-default-features --features "$NCP_ROUTER"
run cargo clippy -p router-app --target $THUMB --features router,green-power
run cargo clippy -p zigbee-runtime --all-targets --no-default-features
for set in router router,green-power router,green-power-sink ncp-capacity,green-power-ncp,host-passthrough; do
    run cargo clippy -p zigbee-runtime --all-targets --features "$set"
done
run cargo clippy -p zigbee-runtime --all-targets --no-default-features --features "$NCP_RUNTIME_ALL"
run cargo clippy -p zigbee-runtime --all-targets --no-default-features --features "$NCP_RUNTIME_ALL,ncp-capacity-compact"
run cargo clippy -p zigbee-runtime --all-targets --all-features
run cargo clippy -p zigbee-runtime --target $THUMB --no-default-features --features "$NCP_RUNTIME_ALL"
run cargo clippy -p zigbee-runtime --all-targets --features trust-center
run cargo clippy -p zigbee-runtime --target $THUMB --no-default-features --features journal-pre-erase,router

# ---- Formatting and docs ---------------------------------------------------
run cargo fmt --all --check
run cargo doc --no-deps
run cargo doc --no-deps -p efr32s2-hal --features "$HAL_IMAGE"
run cargo doc --no-deps -p efr32s2-hal --features efr32mg24-pa20,hfxo-38m4hz,link-model
run cargo doc --no-deps -p zigbee-mac --features "$MAC_IMAGE,mock"
exit $FAILED
