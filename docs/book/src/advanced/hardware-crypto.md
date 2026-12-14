# Hardware Crypto

Zigbee security needs only the forward AES-128 block permutation: CCM\*
(NWK/APS frames, Green Power), AES-MMO and HMAC-MMO (key-transport and
key-load keys, Verify-Key hashes, install codes). Every production image runs
these on the chip's AES engine. Software AES (the RustCrypto `aes` fixslice
core behind `SoftwareAes128`) remains only for host tests, the mock
simulators and the explicit A/B build of the EFR32MG24 MAC (`zigbee-mac`
feature `soft-aes`).

## One path for every AES user

```text
NWK/APS CCM*, AES-MMO, install codes, Trust Center Verify-Key, Green Power
        |
ForwardAesProvider::forward_cipher(key)   <- implemented by the MAC/PHY
        |
platform HardwareAes128 / engine driver   <- owns the peripheral (token)
```

- `PlatformServices: ForwardAesProvider`, so the MAC is the provider. The
  protocol crates call only the `*_with(provider, ..)` functions.
- The Trust Center table (`trust_center::Table::handle_verify_key`,
  `provision_install_code`) and `BdbLayer::set_install_code` take the provider
  as well. Before this, coordinator and NCP images linked the software core
  through these two paths even when their CCM\* ran on hardware.
- The software wrappers (`ccm_star_encrypt`, `derive_key_transport_key`, ...)
  are host/test conveniences. Production code must not call them; the CI
  symbol gates below catch it if it does.

## Engine contract

Each backend follows the same rules:

- The chip HAL (or the MAC backend, where the radio driver lives) owns the
  peripheral through a one-time token. The composition root constructs the
  engine and calls `install_aes_engine(..)`.
- Installation runs a known-answer test. A failure stops the image before
  Zigbee starts; there is no fall-back to software, at start-up or later (an
  engine that fails a later re-check is retired, never replaced).
- Every hardware wait is bounded. Errors (timeout, engine error flag, lost
  clock, ownership conflict) propagate as `Err`; the stack drops the frame.
  Partial output is never published.
- If the engine's clock or power domain may have been lost, the engine
  revalidates with the KAT before it returns any result.
- A host model of the register protocol passes `zigbee_crypto::kat::run_all`
  (feature `kat`): FIPS-197/SP 800-38A blocks, IEEE 802.15.4-2006 Annex C.2.1
  and C.2.3 CCM\* frames (reference CCM\* with MIC-64), Zigbee `M = 4` CCM\*
  frames through the production path, and the install-code AES-MMO vector.

## Platform status

Validation levels: *build* = all CI images build and pass the symbol gate;
*host* = engine model passes the KATs and fail-closed tests; *silicon* =
startup KAT passed on the chip; *ZHA* = secured join (unique TCLK +
Verify-Key), interview, reports and reset/resume proven with this engine.

| Platform | Engine | Ownership notes | Status |
|---|---|---|---|
| EFR32MG24 | RADIOAES (the radio's BA411E AES block, own fetcher/pusher DMA), `efr32s2_hal::radioaes` | singleton (`RadioAes::take`), owned by `efr32s2::Phy`; known answers at `Phy::new` (a missing or failing engine fails the start, `StartError::Aes`), again before the next use after a failed request (a run the engine reports an error in is repeated once, a wrong result is not); an engine that fails that check is retired (`radioaes::is_retired`) and the product resets | host (register model, KATs, retire/no-fallback tests), build; the start-up KAT has not yet been observed passing on silicon (the earlier image fell back to software AES without a trace, so a dongle that ran it does not show it); `zigbee-mac` feature `soft-aes` builds the software core in instead (A/B) |
| Mock simulators | software | host only | — |

The engines and lab results of the removed chips (nRF52, ESP32, TLSR8258,
BL702, EFR32MG1/MG21/MG22, STM32WB55, CC2340R5, CC26x2, PHY62x2) are in the
history at commit `09c8223`. The EFR32MG24 backend runs on its engine; only
the explicit build-time choice `soft-aes` runs the software core.

## CI symbol gates

Upstream's build jobs ran `llvm-nm --demangle` on every image and failed when
a hardware-AES image contained `aes::soft` or `SoftwareAes128`. This
repository builds no image; `kufuchs1/pmg24_rust`'s CI runs the same gate on
its EFR32MG24 images: the default image links no software AES core, the
`soft-aes` image does.

## Size

Replacing the software core with a register driver shrinks every image:
about 0.8–2.9 KB of flash per image on the removed chips (history at
`09c8223`). RAM grows only where the engine needs a static DMA area (EFR32
Series 2: 96–116 B).
