# Silicon Labs EFR32MG24

This repository keeps one chip: the EFR32MG24 (xG24, Series 2 config 4),
the die of the SONOFF Dongle-PMG24 coordinator (EFR32MG24A420F1536IM48,
20 dBm PA, 38.4 MHz crystal). Its board, product and network co-processor
image live in the firmware repository (`kufuchs1/pmg24_rust`); this
repository holds the chip support they build on:

```text
efr32s2-hal   EFR32 Series 2 HAL, chip feature `efr32mg24` through its PA
              variant (`efr32mg24-pa10` / `efr32mg24-pa20`), crystal
              `hfxo-39mhz` / `hfxo-38m4hz`; `rt`, `time-driver`, `isr-ack`,
              `usart0-host` for images
zigbee-mac    feature `efr32mg24`: `efr32s2::Phy` on `SoftMacCore`
```

No PAC is used: the HAL uses MMIO addresses checked against the GSDK 4.5.0
device headers.

The HAL keeps the Series 2 family structure (die-specific items gated on
the chip feature, one radio table module per die), so another xG2x die can
be added again; see `docs/PORTING.md`. The EFR32MG1 (Series 1),
EFR32MG21 and EFR32MG22 support, their boards and images, and the full
version of this guide are in the history at commit `09c8223`
(`git show 09c8223:docs/book/src/platform-guides/efr32.md`).

## EFR32 Series 2 radio driver

### Driver provenance

No RAIL object code, library or sequencer microcode is linked or committed.
Register addresses and field layouts come from the GSDK 4.5.0 device headers
(`platform/Device/SiliconLabs/EFR32MG2x`) and the radio configurator
register maps. The PHY/analog *values* were taken from SWD register dumps of
a lab-only GSDK RAIL program (`RAIL_IEEE802154_Config2p4GHzRadio()`) on the
target die. That program and its dumps are not in the repository. The tables
were reduced to read-write registers that differ from reset.

RAIL normally runs a binary sequencer program on the radio's own core. Here
the sequencer clock is gated (`RAC.CTRL.SEQCLKDIS`) and the CPU does that
work:

- releases the radio state machine (RSM) SEQIF hand-shakes;
- writes the per-state analog values (idle/RX/TX);
- calibrates the VCO with the SYNTH LO counter, caching the result per
  channel and searching again once the die temperature has moved by 5 °C
  (RAIL's sequencer calibrates at every warm-up).

The sequencer microcode is therefore not needed. The cost is CPU time during
warm-up, about 82 µs from idle to RX.

## EFR32MG24 (xG24)

**Status.** The xG24 radio runs with a 39 MHz crystal on both PA variants.
The 20 dBm (HP) PA was lab-tested on one BRD4187A (EFR32MG24B220F1536IM48)
on a BRD4001A WSTK:

- raw TX and RX over the air;
- Imm-Acks, energy detect and RSSI;
- TX and RX current equal to RAIL's;
- the Router (`--features wstk-brd4187`) joined an EmberZNet-coordinated
  test network, passed the interview and resumed from its journal after a
  reset.

The 10 dBm (MP) PA was lab-tested on one xG24 Explorer Kit EK2703A
(EFR32MG24B210F1536IM48):

- TX output equal to RAIL's from −30 to +10 dBm (sniffer);
- RX, Imm-Acks, energy detect and beacon reception;
- the Router (`--features ek2703a`) joined the same network through the
  BRD4187A router as its parent and resumed after a reset.

**MP current unmeasured:** the EK2703A has no current monitor, so the
10 dBm PA's TX current has never been compared with RAIL's.

See [Radio](#radio-captured-xg24-tables),
[Hardware validation](#hardware-validation-brd4187a) and
[10 dBm PA](#10-dbm-mp-pa-ek2703a).

Not proven on hardware (upstream's validation record, commit `09c8223`):

- **38.4 MHz crystal (20 dBm PA)**: the radio is enabled (`hfxo-38m4hz`)
  with the Simplicity SDK 2026.6 38.4 MHz 802.15.4 configuration (that of
  the stock Dongle-PMG24 EmberZNet 9.1 image) and RAIL's per-channel words.
  A SONOFF Dongle-PMG24 ran a home network with the same configuration
  apart from three AGC/LNA words (GSDK 4.5.0's, kept behind `gsdk450-agc`;
  pmg24_rust, first run 2026-12-04). The SDK 2026.6 words and the RAIL
  run-time behaviours rebuilt below have not yet run on silicon; the output
  power, the sensitivity and the CTUNE offset are not yet measured against
  the stock image, and the table still carries the 39 MHz B220 die's
  runtime trims except the PGA DC offset. An xG24 build that names no
  crystal keeps the radio `Unsupported`.
- **Power**: EM2 and the DC-DC converter are untested.

### HAL: what changes on xG24

Every value below was compared against GSDK 4.5.0
(`platform/Device/SiliconLabs/EFR32MG24/Include`, A410F1536IM48 and
A420F1536IM48) with `offsetof()` dumps from the headers.

| block | xG21 / xG22 | xG24 |
|---|---|---|
| flash | at `0x0`, 512 KiB / 1 MiB | at `0x0800_0000`, 1536 KiB, 8 KiB pages; `flash` offsets are relative to `chip::FLASH_BASE` |
| SRAM | 64/96 KiB / 32 KiB | 256 KiB |
| HFXO | `0x4000_C000`; `CTRL.FORCEEN`/`DISONDEMAND` bits 0/1; `FSMLOCK` (+ `MANUALOVERRIDE` on xG22) | `0x4A00_4000`; bits 16/24; no `FSMLOCK`, wait for `STATUS.SYNCBUSY`; XO CTUNE = XI + 40; fixed capacitor on XO only on 20 dBm parts ([PM-5131]) |
| crystal | 38.4 MHz | named by the board: `hfxo-38m4hz` (Dongle-M, 38.4 MHz) or `hfxo-39mhz` (RF-BM-MG24B1, BRD4187A, EK2703A); neither = radio `Unsupported` |
| identity and CTUNE | DEVINFO EUI-64; `MFG_CTUNE` | `devinfo::ieee_address`: `MFG_CUSTOM_EUI_64` (`0x0FE0_0002`) unless all `FF`, else DEVINFO (EmberZNet's precedence; xG21/xG22 MACs keep DEVINFO). `devinfo::hfxo_ctune`: `MODXOCAL` when `MODULEINFO.HFXOCALVAL` is valid, then `MFG_CTUNE` (`0x0FE0_0100`), then the board default (GSDK `sl_device_init_hfxo`); MG24 images log value and source at boot |
| bus clocks | xG22 `CLKEN0/1` | `CLKEN0/1` at other bit positions (GPIO 26, HFXO0 20, USART0 9, LFRCO 22, SYSRTC0 30, MSC 16 in CLKEN1, SE mailbox 10) |
| GPIO | ports at `+0x00` | ports at `+0x30`; USART0 route at `0x720` |
| time base | RTCC | **SYSRTC0** group 0 (compare 0/1, OVF/CMP0/CMP1 at bits 0/1/2), same `rtcc` API and time driver (`SYSRTC_APP` IRQ 67) |
| UART | USART0/1 | USART0 only (+ EUSART0/1, not supported); host link `usart::host` (feature `usart0-host`): LDMA receive into an 8 KiB ring with SYNC-gated quarters (no RX interrupt), LDMA transmit (channel 1 on `TXBL`) from a 2 KiB ring, each transfer loaded on a disabled channel with its done flags clear (as GSDK's drivers; zigbee-rs a5d254ed did not, and a Dongle-PMG24 sent RAM instead of its second transfer), a stalled or errored transfer aborted and counted (`Uart::tx_faults`); not yet hardware-proven (`uart-tx-irq`: the hardware-proven interrupt transmitter, A/B; `link-model`: the transmitter's register model for a product's host tests), the host's XON/XOFF at a byte boundary from the receiver's interrupts (seen when the host's line goes idle or a 2 KiB receive quarter fills: six to eight bytes after an XOFF the host pauses after, up to about 2 KB while it keeps sending; an XOFF holds at most 500 ms), overrun and framing counters |
| LDMA | — | `ldma`: register map and descriptors (same on xG21/xG22/xG24 except the LDMAXBAR `REQSEL` offset); one user, the host UART: receiver on channel 0 (`SYNCTRIG` bits 0..=3), transmitter on channel 1 |
| IRQs | 61 / 64 | 76 (15 and 64 reserved); FRC 33, RAC_RSM 36, USART0_RX/TX 9/10 |
| WDOG0, I2C0 | `0x4A01_8000`, `0x4A01_0000` | `0x4B00_4000`, `0x4B00_0000` |
| TRNG | xG22 CRYPTOACC; xG21 none | Secure Engine mailbox `TRNG_GET_RANDOM` (`se`), wired to `PlatformServices::fill_random` on xG24 only |
| AES (NWK/APS CCM*, MMO) | xG22 CRYPTOACC hardware; xG21 software | `radioaes`: the radio's BA411E AES block (`RADIOAES`, own fetcher/pusher DMA), one ECB block per request as GSDK's `sli_aes_crypt_ecb_radio`, behind the MAC's `ForwardAesProvider`; checked at start-up with `zigbee-crypto`'s known-answer suite: a missing or failing engine fails the start (`efr32s2::StartError::Aes`); after a failed request it is checked again before its next use (a run with an engine error is repeated once, a wrong result is not), and one that fails is retired (`radioaes::is_retired`) for the product to reset. Software AES never stands in at run time; `zigbee-mac` feature `soft-aes` builds it in instead (A/B, a build-time choice) |
| backup RAM | — | `buram`: the 32 retention registers of the backup domain (`0x4008_0000`, `CLKEN0` bit 28, opened by every access, so a fault handler may use them before the clocks are set up); a software, watchdog or lockup reset leaves them as they were, a power-on reset does not. The product guards what it keeps there (PMG24: the last fault's PC, CFSR, LR and uptime) |
| reset cause | — | `reset::take_reset_cause` (`EMU_RSTCAUSE`, same bits on all three dies) |
| CRC | — | `gpcrc`: the GPCRC unit (`0x4008_8000`, `CLKEN0` bit 3) computes the NV journals' CRC-32 (zlib) and ASH's CRC-CCITT, every byte through `INPUTDATABYTE` (as GSDK's bootloader), through hooks with the signature of the table CRCs that only the token of a unit that passed its self-test hands out (`Gpcrc::crc32_hook`, `Gpcrc::crc16_ccitt_hook`); self-test against zlib and CCITT known answers at start-up: a unit that misses one is refused (`gpcrc::Error::Mismatch`) and nothing stands in for it, the product decides (the PMG24 NCP resets); every length on the unit, thread mode only (a hook called from a handler panics). No table answers in the unit's place at run time; `zigbee-runtime`'s `nv_crc` checks the unit against its table on every value it writes or remembers (record CRCs, identity tags, fingerprints) and on every read the unit finds corrupt, and ends the run through the engine's `disagreed` when they differ. Keeping the tables is a build-time choice of the product (PMG24 `table-crc`) |
| interrupt handlers in RAM | — | with `rt` (unless `flash-isr`): the radio, host-link and time-base handlers and everything they reach, the memory functions of `compiler_builtins` included, in `.ram_isr`, and the vector table copied to RAM (`ram-isr.x`, which the image's `memory.x` includes; `__pre_init` copies both and sets VTOR); wakers run in the deferred wake (`SW0`, lowest priority, masked by `BASEPRI` while the MSC is busy) |

The SE writes the TRNG output descriptor and buffer by DMA, possibly after
the bounded wait gave up. Both live in a `static` area that only the holder
of the mailbox lock (`se::MailboxLock`) touches; a submitted command that is
not answered in time, or rejected with `TX_STATUS.TXERROR`, poisons the
mailbox until reset, so a late completion only writes that unused area and
its response is never taken for a later command's. A failed request zeroes
the caller's buffer. Host-model tests in `efr32s2_hal::se` cover the late
completion; host builds have no SE and fail with `se::Error::Unavailable`.

`fill_random` reports SE failures as specific MAC errors: no SE
(`Unavailable`) is `Unsupported`, the platform's "no entropy source";
`Timeout`, `MailboxError` and `Poisoned` are `radio::Error` (a hardware fault);
a non-OK SE result is `SecurityError`; a mailbox
held by another caller is `Other`. Every stack caller fails closed on any of
them (formation, PAN ID, Trust Center keys).

**Poisoned Secure Engine is fatal** (product policy). A poisoned mailbox
only recovers with a reset; on xG24 the TRNG is the NCP's only entropy
source, so the NCP could never form a network or generate a key again
while it kept answering the host. The products live outside this
repository: the SONOFF Dongle-PMG24 coordinator NCP (`kufuchs1/pmg24_rust`,
`products/pmg24/src/fatal.rs`) checks `se::is_poisoned()` after every
main-loop step. On a fault it logs the cause to its RAM log ring, serves
the host link briefly and resets with the cause recorded in the Gecko
`BootloaderResetCause_t` word at `SRAM_BASE` (reason `0x0980`, the
EmberZNet `RESET_FATAL` group with a zigbee-rs extension code; not a
bootload reason, so a resident bootloader starts the application). The
next boot takes and clears the record and answers the host's first ASH
`RST` with `RSTACK` reset code `0x06` (fatal) instead of `0x0B` (the
host's own reset). The product's linker script keeps that word (and the
product's other retained records) out of `.data`/`.bss`, checked by its
`tools/verify-layout.py`.

The other fatal resets of that product use the same record:

| cause | recorded reason | where |
|---|---|---|
| poisoned Secure Engine | `0x0980` | main loop (logged first) |
| panic | `0x0981` | the image builds with `panic = "immediate-abort"`: a panic is a trap instruction, which the `HardFault` handler classifies |
| HardFault | `0x0982` | `HardFault` handler (the product's layout check rejects cortex-m-rt's spinning default) |
| unrecoverable application error | `0x0983` | the product's main loop |
| unexpected interrupt | `0x0984` | `DefaultHandler` |

The reason encoding (every code decodes to itself and is outside the
bootload set) is const-asserted and host-tested there; how the NCP reports
repeated fatal resets to the host is documented in that repository.

Not changed and not yet checked on xG24 silicon: EM2 entry (`power`), DC-DC
(left in bypass), the LFXO (the RF-BM module has one; the time base still uses
the LFRCO), I2C and IADC (not used by these products).

### Radio: captured xG24 tables

The xG24 register map (`efr32_multiphy_configurator/.../efr32xg24/revA1`)
was compared field by field with xG22 rev A2:

- FRC, AGC, MODEM, SYNTH, RAC and RFCRC sit at the xG22 addresses. Every
  offset the shared driver uses is unchanged.
- The RSM has the xG22 handshake (`RAC.CTRL.SEQCLKDIS`, `RAC.SEQIF` with
  the same state bits), so the clock-gated sequencer approach carries over.
- `MODEM.RAMPCTRL/RAMPLEV` moved to `0xD8/0xDC`, and `IRCALCOEFWR0/1` moved
  to `0x278/0x27C`.
- The analog front end is new. The RAC analog registers moved: `RFPATHEN0`
  0x160, `RX` 0x168, `TX` 0x16C, `SYEN` 0x180, `SYLOEN` 0x184,
  `AGCOVERWRITE0/1` 0x1A0/0x1A4, `PACTRL` 0x1C8. The PA comes in a 10 dBm
  (MP) and a 20 dBm (HP) variant.

The values that only silicon can give were captured on the BRD4187A.
GSDK 4.5.0 RAILtest (`config2p4GHz802154`, 39 MHz) ran on the board and was
read over SWD in idle, RX on every channel, CW and packet TX at every HP
level, and during RAIL's PA transitions. The method, raw dumps and decoded
summaries are in `tools/efr32s2-lab/captures/xg24-brd4187a` (at commit 09c82238; the lab tools left the tree in 8a44b3c9).

| value | xG24 (BRD4187A, EFR32MG24B220) |
|---|---|
| BUFC | base `0xBA00_0000`, buffer 0 at `+0x0C`, stride `0x40` (xG22 layout) |
| static PHY | 151 writes. 192 of the 208 registers in GSDK's `sl_rail_ieee802154_config_39MHz.c` equal the silicon. The other 16 are per-state, per-channel or runtime calibrations. |
| per-state analog | idle, RX and TX values of 14 RAC registers, plus `SYNTH.VCDACCTRL/VCORANGE` and `MODEM.IRCAL/PADEBUG` |
| per-channel | RAIL rescales the IF chain on every channel. At 39 MHz, `MODEM.SRCCHF.SRCRATIO2` = 0x3C29 + 0x20·(ch−11) and `DIGMIXCTRL.DIGMIXFREQ` ∝ 1/(`FREQ`+`IFFREQ`) (±1 LSB of RAIL's rounding). `SYNTH.CHCTRL` stays 0 and the channel is set through `SYNTH.FREQ`. |
| HP PA | RAIL's 29 levels from −24.9 to +20.0 dBm. `RAC.PACTRL` = slice<<12 \| power<<4 (+ bit 10 in TX). `MODEM.RAMPLEV` = the DEVINFO byte of the slice (`0x0FE0_8250..5B`, `D6..D0` on this die). |
| PA power-up | RAIL's order, sampled on the target: see the PA current fix below |
| RSSI | offset −50 dB: RAIL reports `floor(FRAMERSSI/4) − 50`, and the driver's trailer RSSI matches |
| LQI | EmberZNet registers RAIL's 802.15.4 RSSI→LQI map: 0 below −99 dBm, 255 from −36 dBm, `(RSSI + 100) · 4` in between. The stack's own LQI stays linear over −100..−20 dBm (`zigbee_mac::lqi::from_rssi_dbm`, NWK link costs); `lqi::to_rail_scale` converts it losslessly for EmberZNet-compatible host interfaces |
| IR calibration | DEVINFO `0x0FE0_8248/824C` → `MODEM.IRCALCOEFWR0/1` (0x80FBFFEF on this die) |
| `RAC.RFLOCK0` | `0x0006_0000` is set at boot (0 and 10 dBm PAs locked on this part); the driver never writes it |

**Crystal.** The 39 MHz tables come from the silicon (`hfxo-39mhz`). The
38.4 MHz build (`hfxo-38m4hz`, Dongle-M) differs in the 21 registers in
which GSDK's `…_38M4Hz.c` differs from the 39 MHz file. Evidence for it:

- The stock Dongle-M image (`zigbee_ncp_uart_hw_donglem_v7.4.5.gbl`)
  contains GSDK 4.5.0's `sl_rail_ieee802154_phy_2G4Hz_38M4Hz_modemConfigBase`
  and `_modemConfig` byte for byte (238 + 66 configuration words; the
  pointers differ) and the same `phyInfo` (`src2Denominator` 60 MHz,
  `synthCache` `0x02104911`). The FEM and antenna-diversity variants
  match only partly, and no 39 MHz value occurs
  (`tools/efr32s2-lab/captures/dongle-m-stock` (at commit 09c82238; the lab tools left the tree in 8a44b3c9), reproducible with
  `efr32_radio_capture.py stock-gbl`).
- RAIL computes `SRCRATIO2` and `DIGMIXFREQ` per channel at run time; they
  are not in the image. `xg24::channel_words` reproduces the computation:
  `SRCRATIO2 = round(2^11 · (f_LO/8) / src2Denominator)` (fitted) and
  `DIGMIXFREQ = round(IFFREQ · dec0 · 2^26 / (FREQ + IFFREQ))` (GSDK radio
  configurator, `lynx`). Both reproduce all 16 channels of the 39 MHz
  silicon exactly, and GSDK's channel-11 words at both crystals. The
  earlier proportional scaling was within one LSB.

**SDK 2026.6.** The stock EmberZNet 9.1 image of the Dongle-PMG24
(Simplicity SDK 2026.6) holds a newer configuration: its RAIL channel
configuration for 2.4 GHz O-QPSK at 38.4 MHz, decoded from the image,
equals SDK 2026.6's `config_38M4Hz` on all 207 registers and differs from
GSDK 4.5.0 in `AGC.CTRL4` (`PERIODRFPKD` 4000 → 2000, `0xF80007D0`),
`AGC.GAINRANGE` (`0x00302251`) and the configured bits of
`RAC.LNAMIXTRIM4` (`0x41…02`). The 38.4 MHz table takes those three
words; feature `gsdk450-agc` keeps GSDK 4.5.0's instead
(`0xF8000FA0`, `0x00303151`, `0x31…02`) for an A/B comparison, and the
39 MHz table keeps its captured values either way. No RAIL run-time code
writes `AGC.CTRL4` or `LNAMIXTRIM4` (the stock image's RAIL and sequencer
were searched), and `GAINRANGE` only inside RAIL's IR-calibration
measurement, which the 2.4 GHz path does not run: the configuration words
are all of it. Every other register that both the table and
the SDK 2026.6 configuration write holds the configuration's value, except
the run-time ones listed in `xg24.rs`.

**On silicon** the 38.4 MHz build with the GSDK 4.5.0 words
(`gsdk450-agc`) ran a Dongle-PMG24's network; it carries the 39 MHz B220
die's runtime trims (below). The SDK 2026.6 words are the default since the
owner of that network decided to run the stock image's configuration; the
RF peak detector's per-die calibration bits (`LNAMIXTRIM4[19:8]`) stay
another die's. Still open: output power, sensitivity and the CTUNE offset
against the stock image on the same unit, and RAIL's per-state values at
38.4 MHz.

**Die-specific values.** RAIL computes some trims at run time:
`SYNTH.LPFCTRL2RX/TX`, `RAC.IFADCTRIM0`, `LNAMIXTRIM4`, `SYTRIM1`,
`SYNTHREGCTRL`, `RAC.PGACAL` and the `AGC.CTRL0` RSSI shift. The table
carries this die's values; the driver measures `PGACAL` itself and takes
the 20 dBm LO delay (`SYTRIM1[20:18]`) from the die's start-up value, as
RAIL does (below). Whether other dies need their own values for the rest
is open.

### RAIL's run-time behaviours on xG24

RAIL is more than its configuration words: its host library and the
radio-sequencer image change radio registers at run time. Two fact sweeps
went through them for a single-protocol 802.15.4 coordinator on the
Dongle-PMG24 (EFR32MG24A420, 20 dBm PA, 38.4 MHz, one antenna): one over
the RAIL library of Simplicity SDK 2026.6 and the sequencer image (which the
stock EmberZNet 9.1 image of the dongle contains byte for byte, so its
sequencer facts describe the stock dongle), one over the SDK sources,
headers and radio-configurator data. Where they disagreed, the stock
binary and the BRD4187A captures decided. Only facts were taken (register
values, bit meanings, sequences); the code below is this driver's own.

Decision per behaviour: **implemented** (now done as RAIL does),
**equivalent** (already the same in effect), **not applicable** (not
needed for this product).

| behaviour | what RAIL does (evidence) | decision |
|---|---|---|
| SDK 2026.6 AGC/LNA words | `AGC.CTRL4`, `AGC.GAINRANGE`, `RAC.LNAMIXTRIM4` from the configuration only; no run-time writer (stock image, sequencer) | implemented: default of `hfxo-38m4hz`, GSDK 4.5.0 words behind `gsdk450-agc` |
| `FRC.CTRL.LPMODEDIS` | the sequencer sets it on its state transitions while PTI sniffs (`FRC.SNIFFCTRL[1:0]` non-zero) and clears it otherwise. The stock NCP project has no PTI component, so `SNIFFCTRL` stays at reset; the capture had PTI on | implemented: clear (`0x030007A0`, the configuration's value); `keep-lpmodedis` keeps the capture's |
| HFXO `+0x30[10:8]` | the 20 dBm PA's sequencer sets 7 at the start of every TX and 3 at its end (`0x532F` idle/RX, `0x572F` TX on the BRD4187A); the 10 dBm one never | implemented: `xg24::hfxo_tx`, read-modify-write of those three bits with every TX state and at the end of a TX, HP only; `no-hfxo-tx` leaves the word |
| CCA | RSSI **energy** averaged over `ccaDuration` 128 µs against -75 dBm (`rail_types.h`: the peak option uses "peak rather than average RSSI energy" and is the default only on xG23/25/28); busy also "if radio is actively receiving" (`RAIL_CsmaConfig_t`) | implemented: `cca_rssi`, the mean power of the `AGC.RSSI` readings over 8 symbols, back in dB (was the peak; `peak-cca` keeps it). A -50 dBm frame in the last quarter of the window over a -100 dBm floor reads -56 dBm: busy. Busy too while `RAC.STATUS` is in `RXFRAME` when the window opens or closes (`cca_window`), so a frame from a weak neighbour is not cut off by our transmission |
| PGA DC-offset calibration | sequencer, RX warm-up after the VCO calibration: fixed gain, both RF paths' bit 6, `IFPGACTRL` DC-cal fields, DC estimate at offset codes 48 and 16, interpolated zero crossing into `PGACAL`; RAIL applies any result | implemented: `xg24::pga_calibrate` in the held `RXWARM` after the lock, once per PHY programming. Applied only when both channels' estimates change sign between the two codes and fall by at least 16 LSB, else the table's word stays; `no-pga-cal` keeps the table's word. RAIL's run condition (`RAC.SR3` bit 0, `SR0` bit 0, a calibration mask from the configuration) was not traced to all its writers, so whether RAIL repeats it, for example after a temperature calibration, is open |
| IR-calibration word | DEVINFO `0x248`, fallback `0x24C` (erased counts as 0, 0 takes the other word, both erased writes 0) | implemented: `xg24::ircal_word` (was: `0x248` only, else another die's word) |
| HP-PA ramp levels | DEVINFO table only with `DEVINFOREV` ≥ 5 and its first word programmed, else RAIL's built-in level 0xC8 for every slice | implemented: `xg24::ramp_level` (was: the DEVINFO byte per slice, the captured die's byte when erased) |
| PA ramp rate | `MODEM.RAMPCTRL` from the ramp time (stock: 10 µs) and the level: 0x555 at every HP level (0xC8 and the DEVINFO levels alike) | equivalent: `HP_RAMPCTRL` 0x555 (the value of every HP capture and the reset value) written with every power change; the MP table keeps its captured column |
| temperature calibration | `EMU.TEMPLIMITS` window, `EMUDG` interrupt raises `CAL_NEEDED`; the stock NCP then calibrates the current channel | implemented: `Radio::calibrate_temperature`, a receiver left on and searching is restarted (new VCO search, LO delay of the new temperature) after a 5 °C change, with the temperature read once; the MAC calls it before each receive. A frame whose sync word is not yet detected when it restarts is lost, as on any receiver restart. `no-temp-restart` turns it off |
| 20 dBm LO delay `SYTRIM1[20:18]` | the configuration never writes the field. RAIL reads the die's start-up value at its init; on the 20 dBm PA the sequencer adds a die-temperature band offset (+2, +1, 0, 0, −1, −2, −3 for bands of 32 K from 202 K, folded into 0..7) at every synthesizer start, and the field keeps that value after the VCO calibration. Captured die: 6, so 6 from −7 to 56 °C, 5 from 57 °C, 4 from 89 °C, 7 below −7 °C | implemented: `xg24::lo_delay`, base read before the PHY is first programmed, set before every RX and TX warm-up (was: the captured die's 6 at every temperature); `fixed-lo-delay` keeps 6. The PMG24 die's start-up value is not recorded: the SWD check in pmg24's `RF-parity.md` compares it with the stock image's |
| VCO calibration | capacitor-bank search at every warm-up | equivalent: cached LO-counter search per channel and direction, searched again after 5 °C |
| PA power | dBm → raw level by the 3.3 V curve, raw → `PACTRL` slice/power, ramp level per slice | equivalent: the table is RAIL's sweep; every whole dBm from -15 to +20 selects RAIL's setting (test) |
| PA power-up order | slices in reset, manual slice/power, regulators, ramp, steady | equivalent (`pa_ramp_up`) |
| RSSI shift and offset | `AGC.CTRL0.RSSISHIFT` = 28 − PHY offset − board offset (0) | equivalent (`0x01293214`, −50 dB) |
| AGC loop | no run-time AGC changes for 802.15.4 beyond CCA, LBT, average RSSI and calibrations | equivalent |
| per-channel IF words | `SRCRATIO2`, `DIGMIXFREQ` per channel | equivalent (`channel_words`) |
| retiming limits | `XORETIMECTRL`/`DIGCLKRETIMECTRL` from the PHY's retiming table by LO frequency; the table's entry for the crystal is the same at 38.4 and 39 MHz and covers 2405–2480 MHz | equivalent: `0x770` / 0 (all 16 channels captured) |
| `SYTRIM1` LO-divider LDO trims during the VCO calibration | RAIL writes `SYTRIM1` with `[11:4]` from DEVINFO `0x260` into `RAC.SCRATCH6`; the sequencer saves `SYTRIM1`, loads `SCRATCH6`, runs the whole VCO calibration with it and only then restores the saved value (keeping the LO delay). BRD4187A: `0x260` = 0x03, so 3/3 during the calibration, 4/1 after | not reproduced: the driver's VCO search runs with the configured 4/1; the steady state is the same. Open: whether the VCO codes found differ |
| `SYNTHREGCTRL`, `LPFCTRL2` CAL bits, `LNAMIXTRIM4[19:8]` | run-time values whose writer neither sweep found | equivalent: the captured die's values |
| `SYCAL` from `LPFCTRL2` | the sequencer picks `SYCAL` from `CAVAL` | equivalent (follows the table) |
| `VCOCTRL`, `VCORANGE`, `RAC.RX/TX` idle bits | radio init | equivalent (table) |
| HFXO CTUNE | from the `MFG_CTUNE` token, else 130 | equivalent (`clock.rs`, board) |
| auto-ACK, turnaround, Frame Pending | sequencer, 192 µs | equivalent (`isr-ack`, 192 µs) |
| ACK wait | 672 µs to the ACK's sync word | equivalent: the driver's window is longer (864 µs + air time), never shorter |
| address filtering | sequencer filter before the ACK decision | equivalent (`needs_ack`, `foreign`) |
| CSMA-CA | min BE 3, max BE 5, 5 tries, -75 dBm; EmberZNet's `forceTxAfterFailedCca(n)` (bellows sets 1) sends a frame with CCA off after `n` failed CSMA rounds, with its remaining MAC retries also without CCA (per packet, as the stack's API documents) | equivalent (MAC): `MacDriver::set_force_tx_after_failed_cca`, the PHY's `transmit_without_cca`; each forced (re)transmission still waits a random `macMinBE` backoff, so retries are not back to back |
| FIFO error recovery | abort, buffer clear, `RXOVERFLOW` cleared, back to RX | equivalent (`force_off`, `service_overflow`) |
| RX after TX and after a frame | back to RX | equivalent |
| `FRC.WCNTCMP0` | fixed-length mode only | not applicable (802.15.4 length from the PHR) |
| PAN-coordinator ACK of frames without destination | ACKed when the source PAN matches | not applicable: Zigbee frames that request an ACK carry a destination address |
| energy detect averaging | `RAIL_StartAverageRssi` | not applicable: the stack reports the peak of a scan, as EmberZNet |
| `RFLOCK1` PA cap, module `PHYLIMITED`, FENOTCH | fused PA, modules, other PHYs | not applicable (bare A420, 20 dBm unlocked) |
| DC-DC PFMX timeout, EM2/power manager | low-power configurations | not applicable (mains powered, DC-DC off) |
| PTI, coexistence, antenna diversity, RFSENSE, FEM, signal-identifier CCA, channel switching, BLE, sub-GHz, multiprotocol | features and other protocols | not applicable (diagnostics or not on this board) |
| IR calibration by measurement | `RAIL_CalibrateIr` | not applicable (the 2.4 GHz path uses the factory word) |

Counts: 9 implemented, 18 equivalent, 7 not applicable, 1 not reproduced.

**Robustness the sequencer gave for free.** RAIL's sequencer sends the
Imm-Ack in hardware and asserts on a stuck state; this driver's CPU code
does neither, so it adds two lines of defence against the MSC, which holds
every fetch from flash for the milliseconds of a page erase or program
burst. First, the radio's handlers (`FRC`, `TIMER0`, `RAC_RSM`), the host
link's (`USART0_RX`, `USART0_TX`, `LDMA`) and the time base's (`SYSRTC_APP`)
run from RAM with everything they call and the tables they read, and the
vector table is a RAM copy, so the Imm-Ack chain, the UART's DMA chaining
and the host's XON/XOFF keep running during the operation; a handler never
calls a waker (code in flash) itself but marks it for the deferred wake
(`SW0`, the lowest priority, masked while the MSC is busy), and pmg24's
`tools/check-ram-isr.py` proves from the image's disassembly that nothing
these handlers reach, code or data, is in flash. Second, every MSC page
erase and program burst first waits (at most 6 ms) until no Imm-Ack is in
flight or about to start (`radio::ack_idle`, also the plain `fn() -> bool`
a product gives its journal pre-erase scheduler), and a step of the ACK's
transmit chain that ran past its slot gives the ACK up instead of sending
it late. With the handlers in RAM the second line costs at most the rest of
one ACK chain per operation and protects nothing that runs; it stays for a
handler path that is not in RAM. The feature `flash-isr` keeps today's
flash-resident handlers (an A/B fallback): there the second line is the
only one, and frames that complete during the operation stay
unacknowledged (the sender retries). The RAM copy is protected by the MPU
(`efr32s2_hal::mpu`, ARMv8-M PMSAv8), which an image programs after the
copy and before it enables an interrupt: the handlers' code, the
immutable tables they read (`.ram_isr`, `.ram_isr.data`), the flash
driver's RAM loops (`.ram_code`) and the vector copy (`.ram_vectors`) form
one read-only, executable region, rounded to the MPU's 32-byte granule
(`__sram_code..__eram_code`); every other SRAM byte is read-write and
execute-never, the application window in flash read-only and executable,
the rest of flash (a bootloader, the NV journals) read-only and
execute-never, and everything else keeps the default map
(`PRIVDEFENA`; peripherals are execute-never there). A stray store from
task code to a handler or a vector, or a jump into data RAM, then faults
instead of corrupting or running it; DMA masters are not checked by the
CPU's MPU. The MPU is turned on only if the core has the regions
(`MPU_TYPE.DREGION`) and every register reads back as written; otherwise it
stays off and `mpu::enable` reports it (`Refused`), which the PMG24 image
turns into a fatal reset: it never runs without the MPU. `tools/qemu-mpu` runs the HAL's start-up copy
and MPU code on QEMU's Cortex-M33 (mps2-an505) and proves the faults and
that the RAM handlers still run; with the feature `flash-isr` only the RAM
loops (`.ram_code`) form the executable RAM region. The MAC backend re-initializes a
radio that is on but deaf (state machine off for 100 ms, three hardware
failures in a row, or 120 s of silence with eight unanswered acknowledged
transmissions), at most once per back-off (10 s doubling to 16 min). The
die temperature is not used before `EMU_STATUS.FIRSTTEMPDONE`.
Timing: the PGA calibration runs once (about 40 µs), the crystal setting is
one read-modify-write per state change, the LO delay one read-modify-write
per warm-up when its band changed, CCA keeps its 128 µs window, and the
interrupt-driven Imm-Ack keeps its 192 µs turnaround (its path gains the
one crystal read-modify-write, well under 1 µs). The host tests check each
implemented behaviour's register sequence, values and (for the PGA
calibration) its waits against a register model (`radio/mock.rs`). Only
hardware can tell whether the PGA offsets the driver measures equal RAIL's
on the same die, and whether the crystal setting changes anything
measurable.

**A/B switches.** None of the implemented behaviours has run on silicon
with this driver yet, so each can be turned off on its own for a
comparison on hardware: `keep-lpmodedis`, `no-hfxo-tx`, `peak-cca`,
`no-pga-cal`, `no-temp-restart` and `fixed-lo-delay`, all of them together
with `rail-runtime-off`. `rail-runtime-off` with `gsdk450-agc` runs the
radio as zigbee-rs b8fdfc91 did, except for the rules that differ only on
a die with unprogrammed DEVINFO words (IR word, HP ramp levels).

**PA current: found and fixed on hardware.** The first PA ramp followed the
xG21 order: regulators, then stages, then slice and power enables, then the
ramp clock. The output matched RAIL, but the PA drew more than the AEM's
95.7 mA at every level, including 0 dBm, where RAIL draws 25 mA. Snapshots
of steady TX registers were identical to RAIL's.

An on-target sampler in RAILtest (`railtest-sampler/app.c`, one row per
register change, every ~11 µs) showed RAIL's order:

1. Hold the slices in reset (`PACTRL.TXPASLICERST`).
2. Select slice and power manually (`MODEM.PADEBUG` =
   `ENMANPAPOWER|ENMANPASELSLICE`).
3. Power the regulators with their bleeders (`RAC.TX` = 0xC401_3001).
4. After 11–40 µs, release the reset and set `PARAMP` and the output stages
   with `TXPAENRAMPCLK` (0xC3C1_F003).
5. After the ramp, drop the clock and the bleeders (0xC3C1_C001).

`xg24::pa_ramp_up` follows this order, with 40 µs and 16 µs steps. The
current and output now match RAIL (see the table below).

### Hardware validation (BRD4187A)

**Setup**

- BRD4187A Rev A01 on a BRD4001A, driven through hwlab: J-Link OB, VCOM,
  and AEM at 3.3 V with DC-DC bypassed.
- nRF52840 802.15.4 sniffer and injector.
- Lab binary `s2-mg24-air` (`tools/efr32s2-lab` at commit 09c82238, `--features brd4187`,
  linked at `0x0800_0000`): a VCOM console for channel, power, TX bursts,
  RX with Imm-Ack, ED and register dumps.
- Router image `examples/efr32mg24-router --features wstk-brd4187` (upstream,
  history at `09c8223`), running above
  a GSDK 4.5.0 `bootloader-uart-xmodem` built for `brd4187c` at
  `0x0800_0000`.
- Before any write, a verified backup of the original flash was taken
  (fully erased as delivered, hwlab artifact
  `jlink-flash-…-852aad42795f.bin`).

**TX current and output, RAIL vs zigbee-rs**

Channel 26, 125-byte frames back to back. Mean current over the burst;
RSSI is the sniffer's reading. The two images were measured back to back.

| | RAILtest | zigbee-rs |
|---|---|---|
| radio off | 4.1 mA | 3.6 mA |
| RX | 10.3 mA | 9.9–10.1 mA |
| TX 0 dBm | 24.8 mA, −53.0 dBm | 23.7 mA, −52.9 dBm |
| TX 10 dBm | 57.3 mA, −43.0 dBm | 56.5 mA, −42.9 dBm |
| TX 15 dBm | AEM saturated, −37.9 dBm | AEM saturated, −37.3 dBm |
| TX 20 dBm | AEM saturated, −33.0 dBm | AEM saturated, −32.9 dBm |

The two images were also measured alternately on a second channel, 4 × 500
frames: −46, −47, −46 and −45 dBm. During one ten-minute window, the
sniffer read both our lab binary and the Router 10–20 dB lower. Other
devices stayed stable and the TX current did not change. The readings
recovered by themselves. This points to the bench environment, but that is
not confirmed.

**Other gates**

| gate | result |
|---|---|
| RX | Received frames injected by the nRF. The trailer RSSI follows RAIL's convention. |
| synthesizer | Locked on all 16 channels for RX and TX. ED scan ran on every channel. |
| Imm-Ack (lab) | The nRF's ACK-wait got 11 of 11 ACKs for frames to the filter address, and none for other destinations. |
| Imm-Ack (Router, interrupt path) | During a rejoin, the coordinator sent 8 ACK-requested frames. All 8 were ACKed 174–181 µs after the frame end (sniffer). HAL: 9 ACKs, 0 late, maximum turnaround 174 µs. The coordinator ACKed our 5 of 5 at 193 µs. |
| Router join | The test network was formed by zigbee-rs-hub with an EmberZNet NCP. With `permit 120` open, the Router joined within 3 s. Commissioning (Trust Center link key) completed, and the interview went through. |
| reset and reflash | The Router resumed its address from the journals without rejoining, both after a reset and after reflashing the application. |

**Router log fix.** The first Router run joined, but the sniffer saw only
21 of 105 coordinator frames ACKed in time. The rest needed MAC
retransmissions, and their ACKs came 0.9–5 ms late. The cause was the
Router's UART logger: it wrote each line inside `interrupt::free`. A
blocking line takes about 9 ms at 115 200 Bd, and masking interrupts that
long delays the FRC interrupt that sends the Imm-Ack. The HAL cannot detect
this delay: it times frames from interrupt entry, so its `late` counter
stayed at 0.

The logger now borrows the UART in a short critical section and writes the
line with interrupts enabled. The run above was made with that fix. The
Router's 60 s summary now also prints the queue-full, ACK-failure and
maximum-turnaround counters.

### 10 dBm (MP) PA: EK2703A

The MP PA was captured and verified with the same method on an xG24
Explorer Kit EK2703A (BRD2703A A02, EFR32MG24B210F1536IM48, 39 MHz,
CTUNE 100). The kit has no current monitor, so the comparison with RAIL
uses the nRF sniffer only. The method, raw dumps and decoded summaries,
including a register-by-register comparison with the HP capture, are in
`tools/efr32s2-lab/captures/xg24-ek2703a` (at commit 09c82238; the lab tools left the tree in 8a44b3c9).

**What `efr32mg24-pa10` changes (`xg24::PaPhy`, MP `TX_POWER`)**

| item | MP (B210) | HP (B220) |
|---|---|---|
| RF path | path 1: `RFPATHEN1`, `LNAMIXTRIM1`, `AGCOVERWRITE1.MANLNAMIXRFATT1` | path 0 |
| power | `MODEM.RAMPLEV` per level (RAIL raw + 16..21) and `RAMPCTRL` 0x999/0x888/0x777/0x666; 20 levels from −30.0 to +10.0 dBm | `PACTRL` slice/power, `RAMPLEV` from DEVINFO |
| PA words | `RAC.TX` pre-stage 0xC001_3001, ramp 0xC029_F003, steady 0xC029_C001; `PADEBUG` 0 | 0xC401_3001 / 0xC3C1_F003 / 0xC3C1_C001, `PADEBUG` manual |
| PA trims | `PATRIM0/2/3/5`, `SYTRIM1` (no 20 dBm LO delay), `PATRIM4` unchanged in TX | HP values |
| IR correction | `IRCALCOEFWR0/1` = 0xFFFFFFFF; RAIL ignores the DEVINFO word | DEVINFO word |

The PHY, the channel values (identical on all 16 channels for both dies)
and the per-state values of the shared blocks are the same for both
variants. The power-up order is the same too: slices held in reset during
the pre-stage, then the ramp clock. The runtime calibrations
(`VCOGAIN`, `LPFCTRL2RX/TX`, `VCOCTRL`, `AUXADCTRIM`, `IFADCCAL`,
`LNAMIXTRIM3/4`, `PGATRIM`, `PGACAL`) are the EK2703A die's values in MP
builds, as the BRD4187A die's are in HP builds.

**TX output, sniffer RSSI on channel 26** (back to back, 125-byte frames):

| requested | RAILtest | zigbee-rs |
|---|---|---|
| −30 dBm | −73.3 dBm | −73.0 dBm |
| −10 dBm | −51.1 dBm | −51.0 dBm |
| 0 dBm | −42.0 dBm | −42.0 dBm |
| 5 dBm | −37.0 dBm | −36.5 dBm |
| 10 dBm | −32.0 dBm | −31.9 dBm |

**Other results**

Lab binary `s2-mg24-air --features ek2703`:

- 12 of 12 Imm-Acks to the nRF's ACK-wait, and none for another address;
- RX RSSI −49 dBm for the nRF at 0 dBm;
- energy detect on all 16 channels with the synthesizer locked;
- 44 beacons for one beacon request on the lab ZHA network's channel.

Router `--features ek2703a`, running above a GSDK `bootloader-uart-xmodem`
built for `brd2703a`:

- **Join.** It joined the hub's test network with the BRD4187A
  Router as its parent. This also exercises the xG24 HP Router as a
  parent. Commissioning completed.
- **Imm-Acks.** The sniffer saw 22 of 24 ACKed 158–169 µs after the frame
  end, and the HAL reported a maximum turnaround of 165 µs. The two
  misses were the first two copies of one frame right after the join,
  during the journal writes.
- **Coordinator ACKs.** The coordinator ACKed 30 of 30 of our frames.
- **Resume.** The Router resumed its address from its journals after a reset.

**Not verified on hardware:**

- the 10 dBm tables on an RF-BM-MG24B1 (A410) or any other MP die;
- MP TX current (the EK2703A has no AEM);
- the 38.4 MHz tables' output power, sensitivity and CTUNE offset against
  the stock image (they run a Dongle-PMG24's network);
- CCA against a jammer (the Routers' CSMA ran without failure);
- EM2 and DC-DC;
- end-device children and Frame Pending through an xG24 Router (the EK2703A
  joined through the BRD4187A as a router child);
- OTA and GBL upload;
- long-duration runs;
- the NCP on an MP die (it ran on the BRD4187A, see below).
