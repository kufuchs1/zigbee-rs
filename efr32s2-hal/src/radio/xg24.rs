//! xG24 (EFR32MG24) IEEE 802.15.4 2.4 GHz O-QPSK tables.
//!
//! Provenance: SWD register snapshots of an EFR32MG24B220F1536IM48
//! (BRD4187A Rev A01 on a BRD4001A WSTK, DEVINFO PRODREV 0x19, 39 MHz HFXO,
//! CTUNE 95, DC-DC in bypass) running GSDK 4.5.0 `RAILtest` 2.16.7 with
//! `RAIL_IEEE802154_Config2p4GHzRadio()` (lab-only instrument, not shipped),
//! taken in idle, RX search and TX (CW tone and 127-byte frames) on every
//! channel and at every HP-PA level RAIL selects for -25..+20 dBm, plus an
//! on-target sampler of RAIL's PA transitions (every ~11 us). The raw
//! dumps, the capture method and a decoded summary were in
//! `tools/efr32s2-lab/captures/xg24-brd4187a`, which is in the history at
//! commit 09c82238 (the lab tools left the tree in 8a44b3c9). The 10 dBm
//! (MP) PA values ([`PaPhy`], the MP [`TX_POWER`] table and PA words) come
//! from the same captures on an EFR32MG24B210F1536IM48 (xG24 Explorer Kit
//! EK2703A, BRD2703A A02, 39 MHz, CTUNE 100, DC-DC in bypass, RAIL ramp
//! 10 us): `tools/efr32s2-lab/captures/xg24-ek2703a` at the same commit.
//! The static table is reduced to the read-write registers whose value
//! differs from the GSDK radio configurator register map (`efr32xg24` rev
//! A1) reset value; 192 of the 208 registers of GSDK's
//! `sl_rail_ieee802154_config_39MHz.c` match the silicon exactly, the other
//! 16 are per-state, per-channel or RAIL runtime calibrations (listed in
//! the capture summary). The values are register *settings*, not code: no
//! RAIL object code or sequencer microcode is used.
//!
//! The radio state machine has the xG22 hand-shake (`RAC.CTRL.SEQCLKDIS`,
//! `RAC.SEQIF`, identical state bits), so the clock-gated sequencer
//! approach of the xG22 driver (`radio/xg22.rs`, removed in 8a44b3c9 with
//! the other chips) carries over. Differences from xG22:
//! - `MODEM` registers moved (`RAMPLEV` 0xDC, `IRCALCOEFWR0/1` 0x278/0x27C);
//!   BUFC is at `0xBA00_0000` with the xG22 buffer layout.
//! - The IF ADC clock follows the LO, so RAIL rescales `MODEM.SRCCHF`
//!   (`SRCRATIO2`, proportional to the LO frequency) and `MODEM.DIGMIXCTRL`
//!   (`DIGMIXFREQ`, inversely proportional) on every channel
//!   ([`select_channel`]).
//! - The 20 dBm (HP) PA takes its power from `RAC.PACTRL` (`TXPASELSLICE`,
//!   `TXPAPOWER`) and its ramp level from `MODEM.RAMPLEV`, which RAIL reads per
//!   slice from DEVINFO ([`DEVINFO_RAMPLEV`]). The PA output follows the MODEM
//!   ramp only while `RAC.TX.TXPAENRAMPCLK` clocks it (CPU ramp in
//!   `TXWARM`/`TXPD`, as on xG21). The power-up order is RAIL's, sampled on the
//!   target ([`pa_ramp_up`]): slices held in `PACTRL.TXPASLICERST` with manual
//!   slice/power selection while the regulators come up. Without it the output
//!   is right but the PA draws more than 95 mA at every level.
//! - `RAC.RFLOCK0` is set by the boot (on this part `RACTX0DBM` and
//!   `RACTX10DBM`: only the 20 dBm PA is usable) and is never written here.
//!
//! Crystal: the BRD4187A capture is at 39 MHz (feature `hfxo-39mhz`). The
//! 38.4 MHz table (feature `hfxo-38m4hz`, SONOFF Dongle-PMG24 and Dongle-M)
//! differs only in the registers in which the 38.4 MHz configuration
//! differs from the 39 MHz one ([`XTAL`]). The 38.4 MHz table holds the
//! Simplicity SDK 2026.6 configuration, which the stock `EmberZNet` 9.1 image
//! of the Dongle-PMG24 runs. It differs from GSDK 4.5.0's
//! `sl_rail_ieee802154_config_38M4Hz.c` (byte-identical, 304 of 304
//! configuration words plus the `phyInfo` words, to the one inside the stock
//! Dongle-M `EmberZNet` 7.4.5 image) in three AGC/LNA words; feature
//! `gsdk450-agc` keeps GSDK 4.5.0's for an A/B comparison ([`XTAL`]). The
//! per-channel `SRCRATIO2`/`DIGMIXFREQ` are not stored in either: RAIL
//! computes them per channel, and [`channel_words`] reproduces that
//! computation (exact on all 16 channels of the 39 MHz silicon). The 38.4 MHz
//! path with the GSDK 4.5.0 words ran one Dongle-PMG24's network (first
//! hardware run 2026-12-04). Both carry the 39 MHz B220 die's runtime trims
//! ([`PaPhy`]) except where the driver reproduces RAIL's run-time
//! calibration (the PGA DC offset, [`pga_calibrate`]).
//! An xG24 build that selects neither crystal feature keeps [`SUPPORTED`]
//! `false`.
//!
//! PA variants: the HP PA (`efr32mg24-pa20`, BRD4187A, B220) and the MP PA
//! (`efr32mg24-pa10`, EK2703A, B210) were each captured on one die. They
//! differ in the RF path RAIL drives (0 and 1: one RF pin is bonded out),
//! the PA trims and power programming, the PA power-up words and the IR
//! calibration ([`PaPhy`]); the PHY, the per-state values of the shared
//! blocks and the PA power-up order are the same.
//!
//! Deviations from the snapshot:
//! - `RAC.CTRL` sets `SEQCLKDIS` and clears `CPUWAITDIS` (RAIL: `0x0400_0380`).
//! - Sequencer scratch (`RAC.SRn`, `SCRATCHn`), interrupt enables/flags,
//!   `FRC.SNIFFCTRL` (PTI, left at reset: the stock NCP has no PTI component),
//!   `FRC.WCNTCMP2` (RAIL keeps the channel index there) and
//!   `SYNTH.CHSP`/`FREQ` (programmed by the driver) are not taken from RAIL.
//! - `FRC.TRAILRXDATA` is overridden after the table (RSSI trailer byte).
//! - `MODEM.IRCALCOEFWR0/1` are replaced by the per-die DEVINFO word at
//!   [`DEVINFO_IRCAL`] when it is programmed (RAIL writes that word).
//! - `FRC.CTRL.LPMODEDIS` (bit 18) is clear, the configuration's value: RAIL's
//!   sequencer sets it only while PTI sniffing is on (`FRC.SNIFFCTRL[1:0]`),
//!   which it was in the capture and is not on the stock NCP ([`FRC_CTRL`]).
//! - `RAC.SYTRIM1[20:18]` (the 20 dBm LO delay) follows the die temperature
//!   from the die's start-up value, as RAIL's sequencer moves it
//!   ([`lo_delay`]); the table holds the captured die's value.
//! - Registers RAIL owns at run time keep the silicon's value, not the PHY
//!   configuration's: `FRC.WCNTCMP0` (`0xFF`),
//!   `RAC.SYNTHREGCTRL.CHPLDOVREFTRIM` (2; the configuration writes 4), the
//!   RSSI shift of `AGC.CTRL0` (38 = 28 less the PHY's -10 dB RSSI offset, as
//!   RAIL computes it with no board offset), and the bits the configuration's
//!   AND records keep in `SYNTH.LPFCTRL2RX/TX`, `RAC.IFADCTRIM0` and
//!   `RAC.LNAMIXTRIM4` (the captured die's). Every other register both write
//!   holds the configuration's value.

use super::{
    AnalogState,
    CLR,
    Deadline,
    Layout,
    RAC_IF,
    RAC_IF_STATECHANGE,
    REGS,
    RacState,
    SYNTH_CHCTRL,
    Warm,
    rac_state_raw,
    read,
    write,
};
use crate::delay::{cycles, us_to_cycles};

/// The radio runs only when the board names its crystal:
///
/// - `hfxo-39mhz`: tables captured on the silicon and hardware-verified, the 20
///   dBm (HP) PA on the BRD4187A and the 10 dBm (MP) PA on the EK2703A;
/// - `hfxo-38m4hz` (Dongle-PMG24, Dongle-M): the SDK 2026.6 38.4 MHz PHY (that
///   of the stock Dongle-PMG24 `EmberZNet` 9.1 image) with RAIL's per-channel
///   words ([`channel_words`]) and the 39 MHz B220 die's runtime trims. The
///   same PHY with GSDK 4.5.0's three AGC/LNA words (`gsdk450-agc`) runs a
///   Dongle-PMG24's network; output power, sensitivity and CTUNE offset against
///   the stock image on the same unit are not measured yet (platform guide,
///   hardware gates).
///
/// Any other xG24 build fails `Token::init` with `Unsupported` before
/// touching the radio.
pub(super) const SUPPORTED: bool = cfg!(all(
    any(feature = "efr32mg24-pa20", feature = "efr32mg24-pa10"),
    any(feature = "hfxo-39mhz", feature = "hfxo-38m4hz")
));

/// `FRC_IRQn` (GSDK 4.5.0 `efr32mg24*.h`): the `isr-ack` RX-done interrupt.
#[cfg_attr(not(feature = "isr-ack"), expect(dead_code, reason = "only the `isr-ack` interrupt uses it"))]
pub(super) const FRC_IRQN: u32 = 33;

/// `TIMER0_IRQn`: the `isr-ack` turnaround timer.
#[cfg_attr(not(feature = "isr-ack"), expect(dead_code, reason = "only the `isr-ack` interrupt uses it"))]
pub(super) const TIMER0_IRQN: u32 = 4;

/// `RAC_RSM_IRQn`: the radio state machine's state change interrupt.
#[cfg_attr(not(feature = "rt"), expect(dead_code, reason = "only the `rt` interrupt handler uses it"))]
pub(super) const RAC_RSM_IRQN: u32 = 36;

/// Radio block bases; BUFC base, first buffer and stride as read from the
/// silicon (RAIL's buffers 0..3 at `0xBA00_000C + n * 0x40`).
pub(super) const LAYOUT: Layout = Layout {
    frc:             0xB800_4000,
    agc:             0xB800_C000,
    modem:           0xB801_4000,
    synth:           0xB801_8000,
    rac:             0xB802_0000,
    bufc:            0xBA00_0000,
    bufc_buf0:       0x0C,
    bufc_buf_stride: 0x40,
    agc_rssi:        0x18,
};

/// DEVINFO word holding the 2.4 GHz IR-calibration coefficients; RAIL
/// writes it to `MODEM.IRCALCOEFWR0/1` (`0x80FB_FFEF` on the captured die,
/// stored twice, at 0x248 and 0x24C; [`ircal_word`]).
pub(super) const DEVINFO_IRCAL: u32 = 0x0FE0_8248;

/// The second DEVINFO IR-calibration word, RAIL's fallback for the first.
pub(super) const DEVINFO_IRCAL_ALT: u32 = 0x0FE0_824C;

/// RSSI adjustment (dB) applied to `AGC.RSSI`/`FRAMERSSI` and the RX trailer
/// byte. RAIL subtracts 200 quarter-dB from `AGC.RSSI[15:6]`, as on xG22:
/// frames from the nRF sniffer at 0 dBm read `FRAMERSSI` -5.75 dBm raw and
/// RAIL reported -56 dBm; the idle `AGC.RSSI` of -47.5 raw read -97.5 dBm
/// through `RAIL_GetRssi`. GSDK's xG24 `SL_RAIL_UTIL_RSSI_OFFSET` is 0.
pub(super) const RSSI_ADJUST_DBM: i8 = -50;

/// `MODEM.IRCALCOEFWR0`, the first IR-calibration coefficient word.
pub(super) const MODEM_IRCALCOEFWR0: u32 = 0xB801_4278;

/// `MODEM.IRCALCOEFWR1`, the second IR-calibration coefficient word.
pub(super) const MODEM_IRCALCOEFWR1: u32 = 0xB801_427C;

/// `SYNTH.LOCNTCTRL.FCALRUNCLKEN` (bit 11, as on xG22).
pub(super) const LOCNT_FCALRUNCLKEN: u32 = 1 << 11;

/// 39 MHz (BRD4187A, RF-BM-MG24B1): silicon values; the per-channel
/// columns are the RAIL values read on every channel.
#[cfg(feature = "hfxo-39mhz")]
pub(super) const XTAL: XtalPhy = XtalPhy {
    agc_ctrl4:        0xF800_0FA0,
    agc_gainrange:    0x0030_3151,
    agc_gainsteplim0: 0x0000_06C0,
    antswctrl1:       0x0006_9069,
    cf:               0x0000_0002,
    chfcoe:           [0x365E_63DE, 0x0007_6FBF, 0x0016_EA6F, 0x00CE_30E5, 0x0ED9_B9B2, 0x0494_844B, 0x24A9_1F5A],
    digmixfreq:       [
        0x254F8, 0x253BB, 0x2527F, 0x25145, 0x2500C, 0x24ED4, 0x24D9E, 0x24C69, 0x24B35, 0x24A02, 0x248D1, 0x247A1,
        0x24672, 0x24544, 0x24418, 0x242ED,
    ],
    iffreq:           0x0010_47F1,
    lnamixtrim4:      0x3100_0002,
    srcratio:         [
        0x3C29, 0x3C49, 0x3C69, 0x3C89, 0x3CA9, 0x3CC9, 0x3CE9, 0x3D09, 0x3D29, 0x3D49, 0x3D69, 0x3D89, 0x3DA9, 0x3DC9,
        0x3DE9, 0x3E09,
    ],
    txbr:             0x00F0_0249,
};

/// 38.4 MHz (SONOFF Dongle-PMG24, Dongle Max, Dongle-M): the Simplicity SDK
/// 2026.6 `config_38M4Hz` values, which the stock `EmberZNet` 9.1 image of
/// the Dongle-PMG24 runs (decoded from its RAIL channel configuration: 207
/// of 207 registers equal). It differs from GSDK 4.5.0's (the stock Dongle-M
/// `EmberZNet` 7.4.5 image, the configuration of the first hardware run on
/// 2026-12-04) only in the AGC's `CTRL4.PERIODRFPKD` (4000 -> 2000) and
/// `GAINRANGE` (`GAININCSTEP` 1 -> 2, `PNGAINSTEP` 3 -> 2), and in the
/// configured bits of `RAC.LNAMIXTRIM4` (`RFPKDTHRESHSELHI` 3 -> 4,
/// [`XtalPhy::lnamixtrim4`]); feature `gsdk450-agc` keeps GSDK 4.5.0's three
/// words. No RAIL run-time code writes any of the three (the stock image's
/// RAIL and sequencer were checked): the configuration words are all of it.
/// The RF peak detector's calibration bits (`LNAMIXTRIM4[19:8]`) stay the
/// captured die's. Per-channel columns
/// from [`channel_words`] with that configuration's `phyInfo`
/// (`src2Denominator` 60 MHz) and `MODEM.CF` (`DEC0` = 0: decimation 3).
#[cfg(not(feature = "hfxo-39mhz"))]
pub(super) const XTAL: XtalPhy = {
    let (srcratio, digmixfreq) = channel_words(38_400_000, 0x4911, 60_000_000, 3);
    XtalPhy {
        agc_ctrl4: if cfg!(feature = "gsdk450-agc") { 0xF800_0FA0 } else { 0xF800_07D0 },
        agc_gainrange: if cfg!(feature = "gsdk450-agc") { 0x0030_3151 } else { 0x0030_2251 },
        agc_gainsteplim0: 0x0000_0740,
        antswctrl1: 0x0006_AAAA,
        cf: 0x0000_0008,
        chfcoe: [0x0BFF_E7E6, 0x000A_A1CD, 0x006A_06BD, 0x004D_B05E, 0x0E42_027D, 0x0222_B6A5, 0x34B2_25FF],
        digmixfreq,
        iffreq: 0x0010_4911,
        lnamixtrim4: if cfg!(feature = "gsdk450-agc") { 0x3100_0002 } else { 0x4100_0002 },
        srcratio,
        txbr: 0x00FF_0264,
    }
};

/// 20 dBm (HP) PA, RF path 0: EFR32MG24B220 on the BRD4187A.
#[cfg(not(feature = "efr32mg24-pa10"))]
const PA: PaPhy = PaPhy {
    auxadctrim:       0x16D5_55A2,
    ifadccal:         0x0000_1A00,
    ircal:            0x80FB_FFEF,
    lnamixtrim0:      0x0000_0150,
    lnamixtrim3:      0x0000_020A,
    lnamixtrim4:      0x3109_E702,
    lpfctrl2rx:       0x01CB_43A5,
    lpfctrl2tx:       0x008D_23A5,
    patrim2:          0x0000_0600,
    patrim3:          0x008D_13EA,
    patrim5:          0x001B_1500,
    pgacal:           0x0000_1F22,
    pgatrim:          0x0000_0F1D,
    rfpathen:         0xB802_0160,
    sytrim1:          0xCFF8_0410,
    tx_agcoverwrite1: 0x0000_007F,
    tx_patrim4:       0x00FF_4420,
    vcoctrl:          0x0000_0A4C,
    vcogain:          0x0000_00CA,
};

/// 10 dBm (MP) PA, RF path 1: EFR32MG24B210 on the EK2703A (BRD2703A).
/// `PATRIM3`/`SYTRIM1` are the values RAIL leaves after its first MP
/// transmission (`SYLODIVLDOTRIMNDIOTX` 1 instead of 4, no 20 dBm LO
/// delay); `LNAMIXTRIM0` is the reset value (inactive path).
#[cfg(feature = "efr32mg24-pa10")]
const PA: PaPhy = PaPhy {
    auxadctrim:       0x16D5_5522,
    ifadccal:         0x0000_1200,
    ircal:            0xFFFF_FFFF,
    lnamixtrim0:      0x0000_0110,
    lnamixtrim3:      0x0000_0288,
    lnamixtrim4:      0x3109_2402,
    lpfctrl2rx:       0x01CB_4325,
    lpfctrl2tx:       0x008D_2325,
    patrim2:          0x0000_4011,
    patrim3:          0x003A_10AA,
    patrim5:          0x0017_1900,
    pgacal:           0x0000_2121,
    pgatrim:          0x0000_0F19,
    rfpathen:         0xB802_0164,
    sytrim1:          0xCFE0_0110,
    tx_agcoverwrite1: 0x007F_0000,
    tx_patrim4:       0x0000_4020,
    vcoctrl:          0x0000_044C,
    vcogain:          0x0000_00A9,
};

/// Whether the shared driver writes the DEVINFO IR-calibration word over
/// [`PaPhy::ircal`] (RAIL does on the HP part only).
pub(super) const DEVINFO_IRCAL_APPLIES: bool = cfg!(not(feature = "efr32mg24-pa10"));

/// The bits of `RAC.LNAMIXTRIM4` that no PHY configuration writes (its
/// records keep them): RAIL's runtime values of the captured die.
const LNAMIXTRIM4_DIE: u32 = 0x000F_FF00;

/// `MODEM.SRCCHF`: the sample rate converter of the channel filter.
const MODEM_SRCCHF: u32 = 0xB801_411C;

/// `SRCCHF`: `INTOSR` | `SRCENABLE2`, ratio in `[26:12]`.
const SRCCHF_FIXED: u32 = 0x8800_0000;

/// `MODEM.DIGMIXCTRL`: the digital mixer.
const MODEM_DIGMIXCTRL: u32 = 0xB801_413C;

/// `DIGMIXCTRL`: `DIGMIXFB` | `DIGMIXMODE`, frequency in `[19:0]`.
const DIGMIXCTRL_FIXED: u32 = 0x0050_0000;

/// `FRC.CTRL`: the configuration's value, `LPMODEDIS` (bit 18) clear. RAIL's
/// sequencer sets that bit on its state transitions only while PTI sniffs
/// (`FRC.SNIFFCTRL[1:0]` non-zero) and clears it otherwise; the stock NCP has
/// no PTI component, so `SNIFFCTRL` stays at reset. `keep-lpmodedis` keeps
/// the BRD4187A capture's value (taken with PTI on) for an A/B comparison.
const FRC_CTRL: u32 = if cfg!(feature = "keep-lpmodedis") { 0x0304_07A0 } else { 0x0300_07A0 };

/// Static PHY + MAC-framing configuration, in ascending address order.
/// `MODEM.SRCCHF`/`DIGMIXCTRL` are per channel ([`select_channel`]).
pub(super) const INIT: &[(u32, u32)] = &[
    (0xB800_4004, 0x0000_0001),           // FRC.EN
    (0xB800_400C, 0x0014_8001),           // FRC.DFLCTRL
    (0xB800_4010, 0x0000_407F),           // FRC.MAXLENGTH
    (0xB800_4020, 0x0000_00FF),           // FRC.WCNTCMP0
    (0xB800_4040, 0x0000_0000),           // FRC.BLOCKRAMADDR
    (0xB800_4048, FRC_CTRL),              // FRC.CTRL (LPMODEDIS clear: no PTI)
    (0xB800_404C, 0x0000_0060),           // FRC.RXCTRL
    (0xB800_4054, 0x0000_001B),           // FRC.TRAILRXDATA
    (0xB800_4060, 0x0000_0000),           // FRC.PUNCTCTRL
    (0xB800_40A8, 0x0000_0007),           // FRC.AUTOCG
    (0xB800_4108, 0x0000_4000),           // FRC.FCD0
    (0xB800_410C, 0x0000_4CFF),           // FRC.FCD1
    (0xB800_4110, 0x0000_4100),           // FRC.FCD2
    (0xB800_4114, 0x0000_4DFF),           // FRC.FCD3
    (0xB800_C004, 0x0000_0001),           // AGC.EN
    (0xB800_C020, 0x0129_3214),           // AGC.CTRL0
    (0xB800_C024, 0x0000_4300),           // AGC.CTRL1
    (0xB800_C028, 0x03B3_80EC),           // AGC.CTRL2
    (0xB800_C02C, 0x5140_7543),           // AGC.CTRL3
    (0xB800_C030, XTAL.agc_ctrl4),        // AGC.CTRL4 (crystal)
    (0xB800_C034, 0x0000_4000),           // AGC.CTRL5
    (0xB800_C038, 0x0007_AAA8),           // AGC.CTRL6
    (0xB800_C044, 0x0000_022E),           // AGC.MANGAIN
    (0xB800_C054, XTAL.agc_gainrange),    // AGC.GAINRANGE (crystal)
    (0xB800_C058, 0xE60D_000E),           // AGC.AGCPERIOD0
    (0xB800_C05C, 0x0000_002A),           // AGC.AGCPERIOD1
    (0xB800_C060, 0x0D0C_0B08),           // AGC.HICNTREGION0
    (0xB800_C064, 0x0000_000D),           // AGC.HICNTREGION1
    (0xB800_C068, 0x0002_B6D1),           // AGC.STEPDWN
    (0xB800_C06C, XTAL.agc_gainsteplim0), // AGC.GAINSTEPLIM0 (crystal)
    (0xB800_C070, 0x0000_10BA),           // AGC.GAINSTEPLIM1
    (0xB800_C088, 0x0000_007F),           // AGC.PNRFATT5
    (0xB800_C08C, 0x0000_0000),           // AGC.PNRFATT6
    (0xB800_C090, 0x0000_0000),           // AGC.PNRFATT7
    (0xB800_C0BC, 0x0000_0003),           // AGC.MIRRORIF
    (0xB800_C0CC, 0x0000_0001),           // AGC.LNABOOST
    (0xB801_0004, 0x0000_0001),           // RFCRC.EN
    (0xB801_0020, 0x0000_8408),           // RFCRC.POLY
    (0xB801_4004, 0x0000_0001),           // MODEM.EN
    (0xB801_4048, 0x0000_0010),           // MODEM.MIXCTRL
    (0xB801_404C, 0x0413_F920),           // MODEM.CTRL0
    (0xB801_4050, 0x0062_0007),           // MODEM.CTRL1
    (0xB801_4054, 0x0000_7038),           // MODEM.CTRL2
    (0xB801_4058, 0x0000_0000),           // MODEM.CTRL3
    (0xB801_4060, 0x0F01_6800),           // MODEM.CTRL5
    (0xB801_4064, 0x4024_B840),           // MODEM.CTRL6
    (0xB801_4068, XTAL.txbr),             // MODEM.TXBR (crystal)
    (0xB801_406C, 0x0000_0841),           // MODEM.RXBR
    (0xB801_4070, XTAL.cf),               // MODEM.CF (crystal)
    (0xB801_4074, 0x0008_07B0),           // MODEM.PRE
    (0xB801_4078, 0x0000_00A7),           // MODEM.SYNC0
    (0xB801_4080, 0x0000_6323),           // MODEM.TIMING
    (0xB801_4084, 0x744A_C39B),           // MODEM.DSSS0
    (0xB801_4088, 0x000F_03F0),           // MODEM.MODINDEX
    (0xB801_408C, 0x6000_8000),           // MODEM.AFC
    (0xB801_4090, 0x0000_0ABE),           // MODEM.AFCADJLIM
    (0xB801_4094, 0x3010_0101),           // MODEM.SHAPING0
    (0xB801_4098, 0x7F7F_7050),           // MODEM.SHAPING1
    (0xB801_40E0, 0x0000_0200),           // MODEM.ANARAMPCTRL
    (0xB801_4110, 0x0005_1E33),           // MODEM.DCCOMP
    (0xB801_4120, 0x0000_0B59),           // MODEM.INTAFC
    (0xB801_4124, 0x0783_04FF),           // MODEM.DSATHD0
    (0xB801_412C, 0x0C66_06FF),           // MODEM.DSATHD2
    (0xB801_4130, 0x0783_04FF),           // MODEM.DSATHD3
    (0xB801_4134, 0x03FF_1388),           // MODEM.DSATHD4
    (0xB801_4138, 0xF00A_2090),           // MODEM.DSACTRL
    (0xB801_4140, 0x0000_0000),           // MODEM.VITERBIDEMOD
    (0xB801_4148, 0x5000_0000),           // MODEM.VTCORRCFG1
    (0xB801_414C, 0x0000_3B80),           // MODEM.VTTRACK
    (0xB801_415C, 0x0000_1E00),           // MODEM.CGCLKSTOP
    (0xB801_416C, 0xC00C_1400),           // MODEM.LONGRANGE1
    (0xB801_4170, 0x2821_1A14),           // MODEM.LONGRANGE2
    (0xB801_4174, 0x423B_342E),           // MODEM.LONGRANGE3
    (0xB801_4178, 0x5543_5049),           // MODEM.LONGRANGE4
    (0xB801_417C, 0x0CBA_9876),           // MODEM.LONGRANGE5
    (0xB801_4180, 0x0000_7323),           // MODEM.LONGRANGE6
    (0xB801_4188, 0x6428_2117),           // MODEM.COH0
    (0xB801_418C, 0x001A_1714),           // MODEM.COH1
    (0xB801_4190, 0x7DC8_0420),           // MODEM.COH2
    (0xB801_4194, 0x093A_20A1),           // MODEM.COH3
    (0xB801_41A8, 0x0000_0029),           // MODEM.DIGIGAINCTRL
    (0xB801_41B4, 0x0020_0000),           // MODEM.REALTIMCFE
    (0xB801_41C4, XTAL.antswctrl1),       // MODEM.ANTSWCTRL1 (crystal)
    (0xB801_41D0, 0x0000_0000),           // MODEM.TRECPMPATT
    (0xB801_41D4, 0x0000_00D0),           // MODEM.TRECPMDET
    (0xB801_41D8, 0x0002_0000),           // MODEM.TRECSCFG
    (0xB801_41E4, XTAL.chfcoe[0]),        // MODEM.CHFCOE00 (crystal)
    (0xB801_41E8, XTAL.chfcoe[1]),        // MODEM.CHFCOE01 (crystal)
    (0xB801_41EC, XTAL.chfcoe[2]),        // MODEM.CHFCOE02 (crystal)
    (0xB801_41F0, XTAL.chfcoe[3]),        // MODEM.CHFCOE03 (crystal)
    (0xB801_41F4, XTAL.chfcoe[4]),        // MODEM.CHFCOE04 (crystal)
    (0xB801_41F8, XTAL.chfcoe[5]),        // MODEM.CHFCOE05 (crystal)
    (0xB801_41FC, XTAL.chfcoe[6]),        // MODEM.CHFCOE06 (crystal)
    (0xB801_4200, XTAL.chfcoe[0]),        // MODEM.CHFCOE10 (crystal)
    (0xB801_4204, XTAL.chfcoe[1]),        // MODEM.CHFCOE11 (crystal)
    (0xB801_4208, XTAL.chfcoe[2]),        // MODEM.CHFCOE12 (crystal)
    (0xB801_420C, XTAL.chfcoe[3]),        // MODEM.CHFCOE13 (crystal)
    (0xB801_4210, XTAL.chfcoe[4]),        // MODEM.CHFCOE14 (crystal)
    (0xB801_4214, XTAL.chfcoe[5]),        // MODEM.CHFCOE15 (crystal)
    (0xB801_4218, XTAL.chfcoe[6]),        // MODEM.CHFCOE16 (crystal)
    (0xB801_4224, 0x0000_002C),           // MODEM.FRMSCHTIME
    (0xB801_4228, 0x3675_EE07),           // MODEM.PREFILTCOEFF
    (0xB801_422C, 0x4000_1860),           // MODEM.RXRESTART
    (0xB801_4238, 0x0000_0001),           // MODEM.SQI
    (0xB801_4244, 0x0000_0014),           // MODEM.PHDMODANTDIV
    (0xB801_424C, 0x0400_0008),           // MODEM.PHDMODCTRL
    (0xB801_4278, PA.ircal),              // MODEM.IRCALCOEFWR0 (PA; HP: DEVINFO overrides)
    (0xB801_427C, PA.ircal),              // MODEM.IRCALCOEFWR1 (PA; HP: DEVINFO overrides)
    (0xB801_4280, 0x0000_0000),           // MODEM.ADCTRL1
    (0xB801_4284, 0x0000_0081),           // MODEM.ADCTRL2
    (0xB801_4308, 0x0000_0100),           // MODEM.ADFSM21
    (0xB801_4400, 0x0000_0001),           // MODEM.SPARE
    (0xB801_8004, 0x0000_0001),           // SYNTH.EN
    (0xB801_8038, XTAL.iffreq),           // SYNTH.IFFREQ (crystal)
    (0xB801_8058, PA.vcogain),            // SYNTH.VCOGAIN (die)
    (0xB801_809C, 0x0002_40EB),           // SYNTH.LPFCTRL1CAL
    (0xB801_80A0, 0x0003_7870),           // SYNTH.LPFCTRL1RX
    (0xB801_80A4, 0x0000_C0D5),           // SYNTH.LPFCTRL1TX
    (0xB801_80A8, PA.lpfctrl2rx),         // SYNTH.LPFCTRL2RX (die)
    (0xB801_80AC, PA.lpfctrl2tx),         // SYNTH.LPFCTRL2TX (die)
    (0xB801_80B0, 0x0200_0300),           // SYNTH.DSMCTRLRX
    (0xB801_80B4, 0x0100_0037),           // SYNTH.DSMCTRLTX
    (0xB802_0004, 0x0000_0001),           // RAC.EN
    (0xB802_0014, 0x0800_0380),           // RAC.CTRL (SEQCLKDIS, CPUWAITDIS=0)
    (0xB802_003C, 0x0000_0011),           // RAC.SEQCTRL
    (0xB802_0054, 0x0106_1A7F),           // RAC.STCTRL
    (0xB802_009C, 0x0200_0C00),           // RAC.SYNTHREGCTRL
    (0xB802_00A0, PA.vcoctrl),            // RAC.VCOCTRL (die)
    (0xB802_00A4, 0x0000_4000),           // RAC.CHPCTRL
    (0xB802_00B4, 0x0E20_0000),           // RAC.IFPGACTRL
    (0xB802_00C0, 0x0000_0400),           // RAC.ANTDIV
    (0xB802_00C4, PA.auxadctrim),         // RAC.AUXADCTRIM (die)
    (0xB802_00EC, 0x1151_2F2C),           // RAC.IFADCTRIM0
    (0xB802_00F0, 0x0000_012B),           // RAC.IFADCTRIM1
    (0xB802_00F4, PA.ifadccal),           // RAC.IFADCCAL (die)
    (0xB802_0100, PA.lnamixtrim0),        // RAC.LNAMIXTRIM0 (RF path)
    #[cfg(feature = "efr32mg24-pa10")]
    (0xB802_0104, 0x0000_0150), // RAC.LNAMIXTRIM1 (RF path 1)
    (0xB802_0108, 0x5450_43D0),           // RAC.LNAMIXTRIM2
    (0xB802_010C, PA.lnamixtrim3),        // RAC.LNAMIXTRIM3 (die)
    (0xB802_0110, lnamixtrim4()),         // RAC.LNAMIXTRIM4 (die and crystal)
    #[cfg(feature = "efr32mg24-pa10")]
    (0xB802_0120, 0x0000_00A4), // RAC.PATRIM0 (MP PA)
    (0xB802_0124, 0x0003_4373),           // RAC.PATRIM1
    (0xB802_0128, PA.patrim2),            // RAC.PATRIM2 (PA)
    (0xB802_012C, PA.patrim3),            // RAC.PATRIM3 (PA)
    (0xB802_0134, PA.patrim5),            // RAC.PATRIM5 (PA)
    (0xB802_0148, PA.pgatrim),            // RAC.PGATRIM (die)
    (0xB802_014C, PA.pgacal),             // RAC.PGACAL (die)
    (0xB802_0154, 0x3011_1A17),           // RAC.RFBIASCAL
    (0xB802_0158, 0x0004_0004),           // RAC.RFBIASCTRL
    (0xB802_0174, 0x0C1B_8169),           // RAC.SYTRIM0
    (0xB802_0178, PA.sytrim1),            // RAC.SYTRIM1 (PA)
    (0xB802_0188, 0x0000_0050),           // RAC.SYMMDCTRL
    (0xB802_0198, 0x0000_0770),           // RAC.XORETIMECTRL
];

// ---- Per-state analog values ----------------------------------------------

/// Number of RAC/analog registers switched per radio state.
pub(super) const STATE_REGS: usize = 14;

/// RAC registers RAIL's sequencer rewrites on every state change (diff of
/// the idle, RX-search and TX snapshots, identical on all channels). A
/// static in RAM, as the states below, with the handlers that apply them
/// (`crate::vectors`).
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr.data"))]
static RAC_STATE_REGS: [u32; STATE_REGS] = [
    0xB802_0098, // RAC.SYNTHENCTRL
    0xB802_00B8, // RAC.PAENCTRL
    0xB802_00E8, // RAC.IFADCDBG
    0xB802_0118, // RAC.LNAMIXEN
    0xB802_0130, // RAC.PATRIM4
    0xB802_0150, // RAC.PGACTRL
    0xB802_015C, // RAC.RADIOEN
    PA.rfpathen, // RAC.RFPATHEN0 (HP) / RFPATHEN1 (MP)
    0xB802_0168, // RAC.RX
    0xB802_016C, // RAC.TX
    0xB802_0180, // RAC.SYEN
    0xB802_0184, // RAC.SYLOEN
    0xB802_01A0, // RAC.AGCOVERWRITE0
    0xB802_01A4, // RAC.AGCOVERWRITE1
];

/// `SYNTH.VCDACCTRL`, the VCO control voltage DAC (per state).
const SYNTH_VCDACCTRL: u32 = 0xB801_802C;

/// `SYNTH.VCORANGE` (per state).
const SYNTH_VCORANGE: u32 = 0xB801_8054;

/// `MODEM.IRCAL`: `IRCORREN` | `IRCALEN` in RX only.
const MODEM_IRCAL: u32 = 0xB801_4270;

/// `MODEM.PADEBUG`; RAIL sets `ENMANPAPOWER` | `ENMANPASELSLICE`
/// ([`PADEBUG_MANUAL`]) when it powers the PA up and keeps it through TX:
/// the PA then takes slice and power from `RAC.PACTRL` instead of the
/// MODEM ramp.
const MODEM_PADEBUG: u32 = 0xB801_41B0;

/// `ENMANPAPOWER` | `ENMANPASELSLICE`.
#[cfg_attr(feature = "efr32mg24-pa10", expect(dead_code, reason = "only the HP PA takes manual slice and power"))]
const PADEBUG_MANUAL: u32 = 0x1800;

/// `RAC.PAENCTRL.INVRAMPCLK`; `PARAMP` is driven by [`pa_ramp_up`].
const PAENCTRL_IDLE: u32 = 0x0001_0000;

/// Idle: every RF block off.
#[rustfmt::skip]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr.data"))]
pub(super) static IDLE: AnalogState = AnalogState {
    transmits: false,
    regs: &RAC_STATE_REGS,
    values: [
        0x0000_0000, PAENCTRL_IDLE, 0x0000_001E, 0x0000_0000,
        0x0000_4020, 0x00A2_80C1, 0x0000_0000, 0x0000_0000,
        0x0006_0000, 0x0001_0000, 0x0000_0002, 0x0000_0000,
        0x0000_1400, 0x3FFF_0000,
    ],
    extra: &IDLE_EXTRA,
};

/// The further writes of [`IDLE`].
#[rustfmt::skip]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr.data"))]
static IDLE_EXTRA: [(u32, u32); 4] = [
    (SYNTH_VCDACCTRL, 0x25),
    (SYNTH_VCORANGE, 0xC8),
    (MODEM_IRCAL, 0),
    (MODEM_PADEBUG, 0),
];

/// RX search.
#[rustfmt::skip]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr.data"))]
pub(super) static RX: AnalogState = AnalogState {
    transmits: false,
    regs: &RAC_STATE_REGS,
    values: [
        0x0000_0600, PAENCTRL_IDLE, 0x0000_001F, 0x0000_0008,
        0x0000_4020, 0x00A2_8EF1, 0x0000_0007, 0x0000_000F,
        0x0006_013E, 0x0001_0000, 0x0000_077B, 0x0000_001E,
        0x0000_1400, 0x3FFF_0000,
    ],
    extra: &RX_EXTRA,
};

/// The further writes of [`RX`].
#[rustfmt::skip]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr.data"))]
static RX_EXTRA: [(u32, u32); 4] = [
    (SYNTH_VCDACCTRL, 0xA9),
    (SYNTH_VCORANGE, 0xC8),
    (MODEM_IRCAL, 0x2001),
    (MODEM_PADEBUG, 0),
];

/// `RAC.TX` while the RSM warms up for TX: PA off (the idle value).
/// [`pa_ramp_up`] powers the PA in RAIL's order once the synthesizer is
/// locked.
const TX_PA_BIAS: u32 = 0x0001_0000;

/// TX, with the PA off until [`pa_ramp_up`].
#[rustfmt::skip]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr.data"))]
pub(super) static TX: AnalogState = AnalogState {
    transmits: true,
    regs: &RAC_STATE_REGS,
    values: [
        0x0010_0600, PAENCTRL_IDLE, 0x0000_001E, 0x0000_0008,
        PA.tx_patrim4, 0x00A2_80C1, 0x0000_0007, 0x0000_0042,
        0x0006_00A0, TX_PA_BIAS,   0x0000_077B, 0x0000_080E,
        // RAIL holds the LNA at manual maximum attenuation while it
        // transmits (shared antenna path).
        0x0000_0003, PA.tx_agcoverwrite1,
    ],
    extra: &TX_EXTRA,
};

/// The further writes of [`TX`].
#[rustfmt::skip]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr.data"))]
static TX_EXTRA: [(u32, u32); 4] = [
    (SYNTH_VCDACCTRL, 0xA5),
    (SYNTH_VCORANGE, 0x158),
    (MODEM_IRCAL, 0),
    // HP: manual PA slice/power (`PADEBUG_MANUAL`) from `pa_ramp_up`.
    (MODEM_PADEBUG, 0),
];

// ---- PA power ---------------------------------------------------------------

/// `(deci-dBm, MODEM.RAMPLEV, RAC.PACTRL)` as programmed by GSDK 4.5.0
/// `RAIL_SetTxPowerDbm` on the BRD4187A (`2P4GIG_HP`, 3.3 V, `MODEM.RAMPCTRL`
/// [`HP_RAMPCTRL`]), with RAIL's reported output power. For every whole dBm
/// from -15 to +20 the entry the driver selects
/// ([`super::Radio::set_tx_power_ddbm`]) is the one RAIL selected in that
/// capture's sweep (at -16 dBm RAIL takes the -15.8 dBm entry). `PACTRL`
/// holds `TXPASELSLICE[15:12]` and `TXPAPOWER[7:4]`. The ramp level column is
/// the captured die's DEVINFO byte of that slice, for reference only: the
/// driver programs what RAIL takes on the running die ([`ramp_level`]).
/// Ascending power. The dBm column is RAIL's PA-curve estimate, not a
/// conducted measurement.
#[cfg(feature = "efr32mg24-pa20")]
pub(super) const TX_POWER: &[(i16, u8, u16)] = &[
    (-249, 0xD6, 0x1010),
    (-158, 0xD6, 0x1020),
    (-77, 0xD6, 0x1040),
    (-60, 0xD6, 0x1050),
    (-43, 0xD6, 0x1060),
    (-32, 0xD6, 0x1070),
    (-22, 0xD6, 0x1080),
    (-12, 0xD6, 0x1090),
    (-2, 0xD6, 0x10A0),
    (9, 0xD6, 0x10C0),
    (15, 0xD6, 0x10D0),
    (27, 0xD6, 0x10F0),
    (39, 0xD5, 0x2020),
    (48, 0xD5, 0x2040),
    (59, 0xD5, 0x2070),
    (67, 0xD5, 0x2090),
    (79, 0xD5, 0x20C0),
    (90, 0xD5, 0x3020),
    (99, 0xD5, 0x3060),
    (108, 0xD5, 0x30A0),
    (118, 0xD5, 0x30E0),
    (130, 0xD5, 0x4080),
    (140, 0xD5, 0x5010),
    (149, 0xD5, 0x5080),
    (159, 0xD4, 0x6010),
    (170, 0xD3, 0x7060),
    (180, 0xD3, 0x80E0),
    (190, 0xD2, 0xA060),
    (200, 0xD1, 0xB0E0),
];

/// `(deci-dBm, MODEM.RAMPLEV, MODEM.RAMPCTRL)` as programmed by GSDK 4.5.0
/// `RAIL_SetTxPowerDbm` on the EK2703A (EFR32MG24B210, `2P4GIG_HIGHEST` = MP
/// PA, 3.3 V, RAIL ramp 10 us), RAIL raw levels 0..=79, with RAIL's
/// reported output power (its PA-curve estimate). The MP PA takes its
/// power from the MODEM ramp (`PADEBUG` stays 0, `PACTRL` holds only
/// `TXPASELPREDRVREGVDDPA` in TX): `RAMPLEV` is the level (raw + 16..21),
/// `RAMPCTRL` the per-band ramp rate RAIL switches with it. Ascending power.
#[cfg(feature = "efr32mg24-pa10")]
pub(super) const TX_POWER: &[(i16, u8, u16)] = &[
    (-300, 0x10, 0x999),
    (-229, 0x11, 0x999),
    (-173, 0x12, 0x999),
    (-118, 0x13, 0x999),
    (-62, 0x14, 0x999),
    (-54, 0x15, 0x999),
    (-40, 0x16, 0x888),
    (-28, 0x17, 0x888),
    (-17, 0x18, 0x888),
    (-2, 0x1A, 0x888),
    (5, 0x1B, 0x888),
    (16, 0x1D, 0x888),
    (27, 0x1F, 0x888),
    (38, 0x23, 0x888),
    (49, 0x26, 0x888),
    (60, 0x2B, 0x888),
    (69, 0x31, 0x777),
    (80, 0x3A, 0x777),
    (90, 0x4F, 0x777),
    (100, 0x64, 0x666),
];

/// DEVINFO bytes 0x250..0x25B: HP-PA ramp level per slice 1..=12 (on the
/// captured die `D6 D5 D5 D5 D5 D4 D3 D3 D2 D2 D1 D0`, exactly the
/// `MODEM.RAMPLEV` RAIL programs for each slice).
#[cfg(not(feature = "efr32mg24-pa10"))]
pub(super) const DEVINFO_RAMPLEV: u32 = 0x0FE0_8250;

/// DEVINFO `INFO`: `DEVINFOREV` in `[31:24]`.
#[cfg(not(feature = "efr32mg24-pa10"))]
const DEVINFO_INFO: u32 = 0x0FE0_8000;

/// The first DEVINFO revision whose HP-PA ramp levels RAIL uses.
#[cfg(not(feature = "efr32mg24-pa10"))]
const DEVINFO_RAMPLEV_REV: u32 = 5;

/// RAIL's HP-PA ramp level for every slice on a die whose DEVINFO table it
/// does not use ([`devinfo_ramp_levels`]): its built-in default.
#[cfg(not(feature = "efr32mg24-pa10"))]
const RAMPLEV_DEFAULT: u8 = 0xC8;

/// `MODEM.RAMPCTRL` of the HP PA: RAIL's value for its 10 us ramp
/// (`SL_RAIL_UTIL_PA_RAMP_TIME_US`, the xG24 default, which the stock
/// manifest leaves) at every HP ramp level, DEVINFO's (about 0xD0..0xD6) and
/// [`RAMPLEV_DEFAULT`] alike, at 38.4 and 39 MHz: the value of every HP
/// capture, and the register's reset value.
#[cfg(not(feature = "efr32mg24-pa10"))]
const HP_RAMPCTRL: u32 = 0x555;

/// `MODEM.RAMPLEV` offset (0xCC on xG22).
const MODEM_RAMPLEV: u32 = 0xDC;

/// `RAC.PACTRL`: the PA's slice and power selection.
const RAC_PACTRL: u32 = 0xB802_01C8;

/// `PACTRL.TXPASELPREDRVREGVDDPA`: set by RAIL in TX only.
const PACTRL_TX: u32 = 1 << 10;

/// `MODEM.RAMPCTRL` offset: the ramp rate of each of the three ramps.
const MODEM_RAMPCTRL: u32 = 0xD8;

/// `HFXO0` word at `+0x30`, reserved in the device headers. RAIL's sequencer
/// for the 20 dBm PA (the image the stock NCP runs) sets its bits `[10:8]` to
/// 7 at the start of every transmission and back to 3 at its end; the
/// 10 dBm PA's sequencer never touches it. Read on the BRD4187A under RAIL:
/// `0x532F` in idle and RX, `0x572F` while transmitting. Only those three
/// bits are changed ([`hfxo_tx`]); the rest keeps this die's value.
/// `no-hfxo-tx` leaves the word alone, for an A/B comparison.
#[cfg(not(any(feature = "efr32mg24-pa10", feature = "no-hfxo-tx")))]
const HFXO_TXCFG: u32 = 0x4A00_4030;

/// The bits of [`HFXO_TXCFG`] RAIL switches.
#[cfg(not(any(feature = "efr32mg24-pa10", feature = "no-hfxo-tx")))]
const HFXO_TXCFG_MASK: u32 = 0x700;

/// [`HFXO_TXCFG_MASK`] while transmitting.
#[cfg(not(any(feature = "efr32mg24-pa10", feature = "no-hfxo-tx")))]
const HFXO_TXCFG_TX: u32 = 0x700;

/// [`HFXO_TXCFG_MASK`] otherwise.
#[cfg(not(any(feature = "efr32mg24-pa10", feature = "no-hfxo-tx")))]
const HFXO_TXCFG_IDLE: u32 = 0x300;

// ---- 20 dBm LO delay -------------------------------------------------------

/// `RAC.SYTRIM1`.
const RAC_SYTRIM1: u32 = 0xB802_0178;

/// `SYTRIM1.SYLODIVTLO20DBM2G4DELAY` (`[20:18]`): the 20 dBm LO delay.
const SYTRIM1_LO_DELAY: u32 = 0x001C_0000;

/// Position of [`SYTRIM1_LO_DELAY`].
const SYTRIM1_LO_DELAY_SHIFT: u32 = 18;

/// RAIL's offsets of the LO delay by die-temperature band: band `n` starts
/// at `202 + 32 * n` K (about -71, -39, -7, 25, 57, 89 and 121 °C).
#[cfg(any(test, not(any(feature = "efr32mg24-pa10", feature = "fixed-lo-delay"))))]
const LO_DELAY_BANDS: [i32; 7] = [2, 1, 0, 0, -1, -2, -3];

// ---- PA power ramp ----------------------------------------------------------
//
// The sequence follows RAIL's TX transition, sampled by an on-target loop
// every 11 us: on the BRD4187A (HP) at 0, 5, 10, 15 and 20 dBm, on the
// EK2703A (MP) at -30, -10, 0, 5 and 10 dBm (identical at every level apart
// from the power registers):
//
// 1. `PACTRL.TXPASLICERST` set (with `TXPASELPREDRVREGVDDPA`), on the HP PA
//    `MODEM.PADEBUG` manual slice/power, `RAC.TX` = regulators, bleeders,
//    power/slice enables (+ the 20 dBm `VMID` on HP);
// 2. 11..40 us later `RAC.TX` = output stages with `TXPAENRAMPCLK`, slice reset
//    released, `PAENCTRL.PARAMP` set;
// 3. after the ramp `RAC.TX` = steady value (bleeders and ramp clock off).
//
// `TXPD` reverses it: ramp clock and bleeders on, `PARAMP` cleared, then
// the PA off. Without step 1 (the order the xG21 driver uses) the PA still
// delivers the requested output but draws more than the WSTK AEM's 95 mA
// at every power level. As on xG21, the CPU drives the ramp at the end of
// a held `TXWARM` and in a held `TXPD`.

/// `RAC.RFSTATUS`.
const RAC_RFSTATUS: u32 = 0xB802_00AC;

/// `RFSTATUS.MODRAMPUPDONE`: the MODEM's PA ramp is up.
const RFSTATUS_MODRAMPUPDONE: u32 = 1 << 0;

/// `RAC.PAENCTRL`.
const RAC_PAENCTRL: u32 = 0xB802_00B8;

/// `PAENCTRL.PARAMP`: the PA follows the ramp.
const PAENCTRL_PARAMP: u32 = 1 << 8;

/// `RAC.TX`: the TX analog enables.
const RAC_TX: u32 = 0xB802_016C;

/// Bounded wait for `MODRAMPUPDONE`. HP: RAIL's 10 us ramp (`MODEM.RAMPCTRL`
/// [`HP_RAMPCTRL`]; `RAILtest` reports about 6 us for it). MP: RAIL ramps
/// over 10 us and slower at low levels (`RAMPCTRL` 0x999; up to 36 us between
/// sampled steps).
#[cfg(not(feature = "efr32mg24-pa10"))]
const PA_RAMP_US: u32 = 30;

/// Bounded wait for `MODRAMPUPDONE` (MP, see the HP value).
#[cfg(feature = "efr32mg24-pa10")]
const PA_RAMP_US: u32 = 60;

/// `PACTRL.TXPASLICERST`.
const PACTRL_SLICERST: u32 = 1 << 16;

/// Step 1 (HP): `TXPAENREG`, `TXPAENBLEEDPREDRVREG`, `TXPAENBLEEDREG`,
/// `SYCHPBIASTRIMBUFTX`, `TXPAEN20DBMVMID`, `ENPAPOWER`, `ENPASELSLICE`.
#[cfg(not(feature = "efr32mg24-pa10"))]
const TX_PA_PRESTAGE: u32 = 0xC401_3001;

/// Step 2 and `TXPD` (HP): adds `TXPAENRAMPCLK`, `TXPAENPAOUT`,
/// `TXPAENPREDRVREG` and the 20 dBm stages (bits 22..25).
#[cfg(not(feature = "efr32mg24-pa10"))]
const TX_PA_RAMP: u32 = 0xC3C1_F003;

/// Step 3 (HP): steady TX.
#[cfg(not(feature = "efr32mg24-pa10"))]
const TX_PA_ON: u32 = 0xC3C1_C001;

/// HP: slice and power come from `PACTRL` (manual), not the ramp.
#[cfg(not(feature = "efr32mg24-pa10"))]
const TX_PADEBUG: u32 = PADEBUG_MANUAL;

/// Step 1 (MP): as HP without the 20 dBm `VMID`.
#[cfg(feature = "efr32mg24-pa10")]
const TX_PA_PRESTAGE: u32 = 0xC001_3001;

/// Step 2 and `TXPD` (MP): `TXPAENRAMPCLK`, `TXPAENPAOUT`,
/// `TXPAENPREDRVREG`, `TXPAEN10DBM` and `TXPAEN10DBMPREDRV`.
#[cfg(feature = "efr32mg24-pa10")]
const TX_PA_RAMP: u32 = 0xC029_F003;

/// Step 3 (MP): steady TX (RAIL `0xC029_C001`).
#[cfg(feature = "efr32mg24-pa10")]
const TX_PA_ON: u32 = 0xC029_C001;

/// MP: the level comes from the MODEM ramp (`RAMPLEV`), `PADEBUG` stays 0.
#[cfg(feature = "efr32mg24-pa10")]
const TX_PADEBUG: u32 = 0;

/// RAIL: pre-stage 11..40 us, ramp clock 11..35 us; the longer values.
/// [`pa_prestage`] runs this long before [`pa_ramp_start`].
pub(super) const PA_PRESTAGE_US: u32 = 40;

/// How long the ramp clock runs at least.
const PA_RAMP_CLK_US: u32 = 16;

/// Time from [`pa_ramp_start`] to a steady PA: the ramp clock. The ramp
/// itself is shorter (RAIL: at most 10 us); [`pa_ramp_finish`] waits
/// for a slower one, up to [`PA_RAMP_US`].
#[cfg_attr(not(feature = "isr-ack"), expect(dead_code, reason = "only the `isr-ack` ACK transmission uses it"))]
pub(super) const PA_RAMP_LEAD_US: u32 = PA_RAMP_CLK_US;

/// The driver holds `TXPD` and calls [`pa_ramp_down`] there.
pub(super) const PA_RAMP_IN_TXPD: bool = true;

/// `RAC.TX` with the PA regulators off and their bleeders on (RAIL's
/// `TXPD` exit, HP frame snapshot `0xC3C1_3000`), then the idle value.
const TX_BLEED: u32 = (TX_PA_ON & !(TX_PAENREG | TX_PAENPAOUT | TX_PAENPREDRVREG)) | TX_PABLEEDERS;

/// `RAC.TX.TXPAENREG`: the PA regulator.
const TX_PAENREG: u32 = 1 << 0;

/// `RAC.TX.TXPAENPAOUT`: the PA output stage.
const TX_PAENPAOUT: u32 = 1 << 14;

/// `RAC.TX.TXPAENPREDRVREG`: the pre-driver regulator.
const TX_PAENPREDRVREG: u32 = 1 << 15;

/// `TXPAENBLEEDPREDRVREG` | `TXPAENBLEEDREG`.
const TX_PABLEEDERS: u32 = 0x3000;

#[cfg(not(feature = "efr32mg24-pa10"))]
const _: () = assert!(TX_BLEED == 0xC3C1_3000, "the HP `TXPD` exit is RAIL's");

/// `RAC.AGCOVERWRITE0`.
const RAC_AGCOVERWRITE0: u32 = 0xB802_01A0;

/// `RAC.AGCOVERWRITE1`.
const RAC_AGCOVERWRITE1: u32 = 0xB802_01A4;

// `tx_done` restores these entries of the idle state by index.
const _: () = assert!(
    RAC_STATE_REGS[9] == RAC_TX && RAC_STATE_REGS[12] == RAC_AGCOVERWRITE0 && RAC_STATE_REGS[13] == RAC_AGCOVERWRITE1,
    "`tx_done` restores RAC.TX and RAC.AGCOVERWRITE0/1 by index"
);

// ---- Radio state hand-shake (xG22 layout, `TXPD` held too) ---------------

/// `RAC.SEQIF` offset: the sequencer's state flags, which hold the RSM.
const RAC_SEQIF: u32 = 0x28;

/// Every state flag of `RAC.SEQIF`.
const RAC_SEQIF_ALL: u32 = 0x3FFF_000F;

/// `SEQIF.STATERXWARM`.
const RAC_SEQIF_RXWARM: u32 = 1 << 17;

/// `SEQIF.STATETXWARM`.
const RAC_SEQIF_TXWARM: u32 = 1 << 24;

/// `SEQIF.STATETXPD`.
const RAC_SEQIF_TXPD: u32 = 1 << 26;

/// Warm states are held until the driver has locked the synthesizer (and
/// ramped the PA up); `TXPD` until it has ramped the PA down.
const RAC_SEQIF_HELD: u32 = RAC_SEQIF_RXWARM | RAC_SEQIF_TXWARM | RAC_SEQIF_TXPD;

// ---- PGA DC-offset calibration ---------------------------------------------
//
// RAIL's sequencer calibrates the IF PGA's DC offset in an RX warm-up after
// the VCO calibration (`RAC.PGACAL.PGAOFFCALI/Q`): with the gain fixed and
// the LNA path held off it measures the modem's DC estimate at two offset
// codes and interpolates the code at which the estimate crosses zero. The
// steps below are that sequence (the stock dongle's sequencer image is
// RAIL's, byte for byte), in this driver's code and with its own delays
// (`PGACAL_SETTLE_US` and the next two). The driver runs it in the first RX
// warm-up after each PHY programming. RAIL's run condition reads sequencer
// flags (`RAC.SR3` bit 0, `SR0` bit 0, a calibration mask the configuration
// loads) whose writers were not all traced, so whether RAIL repeats it, for
// example after a temperature calibration, is not established.
// `no-pga-cal` keeps the table's word, for an A/B comparison.

/// `AGC.CTRL0`.
const AGC_CTRL0: u32 = 0xB800_C020;

/// The `AGC.CTRL0` bits RAIL clears for the calibration (26:25; 0 in the
/// PHY already).
const AGC_CTRL0_PGACAL_CLEAR: u32 = 0x0600_0000;

/// `RAC.AGCOVERWRITE0` during the calibration: fixed gain.
const PGACAL_AGCOVERWRITE0: u32 = 0x0000_1457;

/// `RAC.AGCOVERWRITE1` during the calibration: maximum LNA attenuation.
const PGACAL_AGCOVERWRITE1: u32 = 0x3FFF_3FFF;

/// The `AGCOVERWRITE0` bits the calibration releases afterwards.
const PGACAL_AGCOVERWRITE0_RELEASE: u32 = 0x00F0_03F7;

/// The `AGCOVERWRITE1` bits the calibration releases afterwards.
const PGACAL_AGCOVERWRITE1_RELEASE: u32 = 0x0000_3FFF;

/// `RAC.RFPATHEN0`.
const RAC_RFPATHEN0: u32 = 0xB802_0160;

/// `RAC.RFPATHEN1`.
const RAC_RFPATHEN1: u32 = 0xB802_0164;

/// The `RFPATHEN0/1` bit RAIL sets on both paths during the calibration.
const RFPATHEN_PGACAL: u32 = 1 << 6;

/// `RAC.IFPGACTRL`.
const RAC_IFPGACTRL: u32 = 0xB802_00B4;

/// `IFPGACTRL[27:20]`: `DCCALDCGEAR`, `DCCALDEC0`, `DCESTIEN`, `DCRSTEN`.
const IFPGACTRL_DCCAL_FIELDS: u32 = 0x0FF0_0000;

/// The calibration's `IFPGACTRL` setting: `DCCALDCGEAR` 7, `DCESTIEN`,
/// `DCRSTEN` and `DCCALON`.
const IFPGACTRL_DCCAL: u32 = 0x0E38_0000;

/// `IFPGACTRL.DCRSTEN`: released to let the estimate run.
const IFPGACTRL_DCRSTEN: u32 = 1 << 20;

/// `IFPGACTRL.DCCALON`: cleared when the calibration ends.
const IFPGACTRL_DCCALON: u32 = 1 << 19;

/// `RAC.PGACAL`: `PGAOFFCALI[5:0]`, `PGAOFFCALQ[13:8]`.
const RAC_PGACAL: u32 = 0xB802_014C;

/// `PGACAL` with both offsets at code 48, the first measuring point.
const PGACAL_HIGH: u32 = 0x3030;

/// `PGACAL` with both offsets at code 16, the second measuring point.
const PGACAL_LOW: u32 = 0x1010;

/// `PGACAL` at mid-scale (code 32) while the result is computed.
const PGACAL_MID: u32 = 0x2020;

/// `MODEM.DCCOMP`.
const MODEM_DCCOMP: u32 = 0xB801_4110;

/// `DCCOMP.DCCOMPFREEZE`: hold the estimate for the read.
const DCCOMP_FREEZE: u32 = 1 << 3;

/// `MODEM.DCESTI`: the DC estimate, `I[14:0]` and `Q[29:15]`, signed.
const MODEM_DCESTI: u32 = 0xB801_4118;

/// The smallest fall of a channel's DC estimate from code 16 to code 48, in
/// LSB of `MODEM.DCESTI`, that this driver takes as a measurement: half an
/// LSB per offset code, above the noise of a few LSB. A flatter estimate
/// does not follow the offset (a stale or saturated estimator).
const PGACAL_MIN_FALL: i32 = 16;

/// Offset of a register's set alias.
const SET: u32 = 0x1000;

/// Settling with the calibration's paths and gain set. RAIL: 16 units of
/// its sequencer's delay loop, about 19.5 sequencer cycles per unit (6.5
/// passes of a two-instruction loop; the sequencer clock and so the time
/// were not measured). This driver waits 1 us per unit.
pub(super) const PGACAL_SETTLE_US: u32 = 16;

/// Estimator run time at each offset code (RAIL: 8 units).
pub(super) const PGACAL_ESTIMATE_US: u32 = 8;

/// Hold time of the frozen estimate before it is read (RAIL: 1 unit).
pub(super) const PGACAL_FREEZE_US: u32 = 1;

// ---- Crystal-dependent PHY values ----------------------------------------

/// Registers of the 802.15.4 PHY that depend on the HFXO frequency (GSDK
/// 4.5.0 `rail_util_built_in_phys/efr32xg24`: the 38.4 and 39 MHz tables
/// differ in exactly these).
pub(super) struct XtalPhy {
    /// `AGC.CTRL4` (`PERIODRFPKD` 4000 in the GSDK 4.5.0 PHY, 2000 in the
    /// SDK 2026.6 one).
    agc_ctrl4:        u32,
    /// `AGC.GAINRANGE`.
    agc_gainrange:    u32,
    /// `AGC.GAINSTEPLIM0`.
    agc_gainsteplim0: u32,
    /// `MODEM.ANTSWCTRL1`.
    antswctrl1:       u32,
    /// `MODEM.CF`.
    cf:               u32,
    /// `MODEM.CHFCOE0n` (= `CHFCOE1n`).
    chfcoe:           [u32; 7],
    /// `MODEM.DIGMIXCTRL.DIGMIXFREQ` per channel 11..=26.
    digmixfreq:       [u32; 16],
    /// `SYNTH.IFFREQ`.
    iffreq:           u32,
    /// The bits of `RAC.LNAMIXTRIM4` the PHY configures (outside
    /// [`LNAMIXTRIM4_DIE`]): `0x31..02` in the GSDK 4.5.0 PHY (and the
    /// 39 MHz captures), `0x41..02` in the SDK 2026.6 one.
    lnamixtrim4:      u32,
    /// `MODEM.SRCCHF.SRCRATIO2` per channel 11..=26.
    srcratio:         [u16; 16],
    /// `MODEM.TXBR`.
    txbr:             u32,
}

// ---- PA-variant and die values ----------------------------------------------

/// Registers that differ between the two captures besides the PA power
/// programming: the PA variant (and with it the RF path: RAIL drives path 0
/// on the 20 dBm B220 and path 1 on the 10 dBm B210, which bond out one RF
/// pin each), and runtime calibrations RAIL wrote on each die. One die per
/// variant was captured (BRD4187A, EK2703A), so the "die" values are that
/// die's.
pub(super) struct PaPhy {
    /// `RAC.AUXADCTRIM` (die).
    auxadctrim:       u32,
    /// `RAC.IFADCCAL` (die).
    ifadccal:         u32,
    /// `MODEM.IRCALCOEFWR0/1`. HP: RAIL's value is the DEVINFO word
    /// ([`DEVINFO_IRCAL_APPLIES`]); MP: RAIL leaves all-ones (no IR
    /// correction) although DEVINFO holds a word.
    ircal:            u32,
    /// `RAC.LNAMIXTRIM0` (RF path).
    lnamixtrim0:      u32,
    /// `RAC.LNAMIXTRIM3` (die).
    lnamixtrim3:      u32,
    /// `RAC.LNAMIXTRIM4` as RAIL left it on the captured die; only its
    /// [`LNAMIXTRIM4_DIE`] bits are used ([`lnamixtrim4`]).
    lnamixtrim4:      u32,
    /// `SYNTH.LPFCTRL2RX` (die).
    lpfctrl2rx:       u32,
    /// `SYNTH.LPFCTRL2TX` (die).
    lpfctrl2tx:       u32,
    /// `RAC.PATRIM2` (PA).
    patrim2:          u32,
    /// `RAC.PATRIM3` (PA).
    patrim3:          u32,
    /// `RAC.PATRIM5` (PA).
    patrim5:          u32,
    /// `RAC.PGACAL` (die).
    pgacal:           u32,
    /// `RAC.PGATRIM` (die).
    pgatrim:          u32,
    /// `RAC.RFPATHENn` of the bonded RF path (switched per state).
    rfpathen:         u32,
    /// `RAC.SYTRIM1` (PA).
    sytrim1:          u32,
    /// `RAC.AGCOVERWRITE1` in TX: maximum manual LNA attenuation of the
    /// active path (`MANLNAMIXRFATT0` or `MANLNAMIXRFATT1`).
    tx_agcoverwrite1: u32,
    /// `RAC.PATRIM4` in TX (idle and RX: 0x4020).
    tx_patrim4:       u32,
    /// `RAC.VCOCTRL` (die).
    vcoctrl:          u32,
    /// `SYNTH.VCOGAIN` (die).
    vcogain:          u32,
}

/// RAIL's per-channel `SRCRATIO2`/`DIGMIXFREQ` for channels 11..=26.
///
/// The IF ADC clock follows the LO (`f_LO = (FREQ + IFFREQ) * hfxo / 2^19`,
/// high-side injection), so RAIL recomputes both on every channel from the
/// PHY's `phyInfo`:
///
/// - `SRCRATIO2 = round(2^11 * (f_LO / 8) / src2_denominator)`
///   (`src2Denominator`: 40 MHz in the 39 MHz PHY, 60 MHz in the 38.4 MHz one);
/// - `DIGMIXFREQ = round(IF * dec0 * 2^20 / (f_LO / 64))`, that is
///   `IFFREQ*dec0*2^26/(FREQ+IFFREQ)` (GSDK radio configurator, `lynx`
///   `calc_digmixfreq_reg` / `calc_fxo_or_fdec8`; `dec0` = 4 for
///   `MODEM.CF.DEC0` = 2 at 39 MHz, 3 for `DEC0` = 0 at 38.4 MHz).
///
/// The `SRCRATIO2` expression is fitted, not taken from a source: with
/// round-to-nearest both reproduce RAIL's words on all 16 channels of the
/// 39 MHz silicon exactly, and GSDK's channel-11 words at both crystals
/// (test `xg24_channel_words_match_rail`).
#[cfg_attr(
    all(feature = "hfxo-39mhz", not(test)),
    expect(dead_code, reason = "the 39 MHz table holds the captured words; the tests check them against this")
)]
pub(super) const fn channel_words(
    hfxo_hz: u64,
    iffreq_word: u64,
    src2_denominator: u64,
    dec0: u64,
) -> ([u16; 16], [u32; 16]) {
    let mut src = [0_u16; 16];
    let mut mix = [0_u32; 16];
    let den = src2_denominator.strict_mul(2048);
    let mut channel = 11;
    let (mut src_rest, mut mix_rest): (&mut [u16], &mut [u32]) = (&mut src, &mut mix);
    while let (Some((src_word, src_tail)), Some((mix_word, mix_tail))) =
        (src_rest.split_first_mut(), mix_rest.split_first_mut())
    {
        let lo = lo_word(channel, hfxo_hz).strict_add(iffreq_word);
        // Rounded to nearest: (2 * a + b) / (2 * b).
        *src_word = lo.strict_mul(hfxo_hz).strict_mul(2).strict_add(den).strict_div(den.strict_mul(2)).truncate();
        let mix_num = iffreq_word.strict_mul(dec0).strict_shl(26).strict_mul(2).strict_add(lo);
        *mix_word = mix_num.strict_div(lo.strict_mul(2)).truncate();
        (src_rest, mix_rest) = (src_tail, mix_tail);
        channel = channel.strict_add(1);
    }
    (src, mix)
}

/// `RAC.LNAMIXTRIM4`: the captured die's [`LNAMIXTRIM4_DIE`] bits with the
/// crystal's PHY bits ([`XtalPhy::lnamixtrim4`]).
const fn lnamixtrim4() -> u32 { (PA.lnamixtrim4 & LNAMIXTRIM4_DIE) | (XTAL.lnamixtrim4 & !LNAMIXTRIM4_DIE) }

/// `SYNTH.FREQ` word of an O-QPSK channel (same formula as `synth_freq`).
#[cfg_attr(all(feature = "hfxo-39mhz", not(test)), expect(dead_code, reason = "only `channel_words` uses it"))]
const fn lo_word(channel: u64, hfxo_hz: u64) -> u64 {
    channel.strict_sub(11).strict_mul(5_000_000).strict_add(2_405_000_000).strict_shl(19).strict_div(hfxo_hz)
}

/// Channel-dependent PHY registers (called with the RSM off, before
/// `SYNTH.FREQ` is written).
pub(super) fn select_channel(channel: u8) {
    let index = usize::from(channel.clamp(11, 26).strict_sub(11));
    let (Some(&ratio), Some(&freq)) = (XTAL.srcratio.get(index), XTAL.digmixfreq.get(index)) else { return };
    // SAFETY: `SYNTH.CHCTRL`, a radio register (the contract of `write`).
    unsafe { write(REGS.synth + SYNTH_CHCTRL, 0) }
    // SAFETY: `MODEM.SRCCHF`, a radio register.
    unsafe { write(MODEM_SRCCHF, SRCCHF_FIXED | u32::from(ratio).strict_shl(12)) }
    // SAFETY: `MODEM.DIGMIXCTRL`, a radio register.
    unsafe { write(MODEM_DIGMIXCTRL, DIGMIXCTRL_FIXED | freq) }
}

/// Whether RAIL takes the HP-PA ramp levels from DEVINFO on this die: its
/// `DEVINFOREV` is at least [`DEVINFO_RAMPLEV_REV`] and the table's first
/// word is programmed. Otherwise every slice takes [`RAMPLEV_DEFAULT`].
#[cfg(not(feature = "efr32mg24-pa10"))]
fn devinfo_ramp_levels() -> bool {
    // SAFETY: a word of DEVINFO, a read-only information page.
    let info = unsafe { read(DEVINFO_INFO) };
    // SAFETY: likewise.
    let first = unsafe { read(DEVINFO_RAMPLEV) };
    info.strict_shr(24) >= DEVINFO_RAMPLEV_REV && first != u32::MAX
}

/// Ramp level of a `PACTRL` setting, as RAIL programs it: the slice's
/// DEVINFO byte when RAIL uses the DEVINFO table ([`devinfo_ramp_levels`]),
/// else (or for slice 0) [`RAMPLEV_DEFAULT`].
#[cfg(not(feature = "efr32mg24-pa10"))]
fn ramp_level(pa: u16) -> u8 {
    let slice = u32::from(pa.strict_shr(12) & 0xF);
    let Some(index) = slice.checked_sub(1) else { return RAMPLEV_DEFAULT };
    if !devinfo_ramp_levels() {
        return RAMPLEV_DEFAULT;
    }
    // SAFETY: a word of DEVINFO, a read-only information page (slices
    // 1..=15 stay inside 0x250..0x25F).
    let word = unsafe { read(DEVINFO_RAMPLEV.strict_add(index & !3)) };
    word.strict_shr((index & 3).strict_mul(8)).truncate()
}

/// Program a [`TX_POWER`] entry: all three ramp levels ([`ramp_level`];
/// the entry's captured level is not used), RAIL's ramp rate
/// ([`HP_RAMPCTRL`]) and the idle `PACTRL` (slice and power).
#[cfg(not(feature = "efr32mg24-pa10"))]
pub(super) fn write_tx_power(_captured_level: u8, pa: u16) {
    let level = ramp_level(pa);
    // SAFETY: `MODEM.RAMPLEV`, a radio register: the level of all three
    // ramps.
    unsafe { write(REGS.modem + MODEM_RAMPLEV, u32::from_le_bytes([level, level, level, 0])) }
    // SAFETY: `MODEM.RAMPCTRL`, a radio register.
    unsafe { write(REGS.modem + MODEM_RAMPCTRL, HP_RAMPCTRL) }
    // SAFETY: `RAC.PACTRL`, a radio register.
    unsafe { write(RAC_PACTRL, u32::from(pa)) }
}

/// RAIL's crystal setting for the 20 dBm PA ([`HFXO_TXCFG`]): the TX value
/// while a TX state is applied (`on`), the idle value otherwise. A
/// read-modify-write of three bits of an HFXO register (well under 1 us).
#[cfg(not(any(feature = "efr32mg24-pa10", feature = "no-hfxo-tx")))]
pub(super) fn hfxo_tx(on: bool) {
    // SAFETY: an HFXO word, readable and writable (the HFXO registers stay
    // unlocked after `configure_hfxo`); RAIL writes the same bits.
    let value = unsafe { read(HFXO_TXCFG) };
    let bits = if on { HFXO_TXCFG_TX } else { HFXO_TXCFG_IDLE };
    let next = (value & !HFXO_TXCFG_MASK) | bits;
    if next != value {
        // SAFETY: as for the read.
        unsafe { write(HFXO_TXCFG, next) }
    }
}

/// The 10 dBm PA leaves the crystal alone (its RAIL sequencer does), and so
/// does `no-hfxo-tx`.
#[cfg(any(feature = "efr32mg24-pa10", feature = "no-hfxo-tx"))]
pub(super) const fn hfxo_tx(_on: bool) {}

/// `PACTRL` for TX (after [`TX`] was applied).
#[cfg(not(feature = "efr32mg24-pa10"))]
pub(super) fn tx_state_power(ddbm: i16) {
    let (_, _, pa) = super::tx_power_entry(ddbm);
    // SAFETY: `RAC.PACTRL`, a radio register.
    unsafe { write(RAC_PACTRL, u32::from(pa) | PACTRL_TX) }
}

/// Program a [`TX_POWER`] entry of the MP PA: the three ramp levels and
/// the ramp rate; `PACTRL` carries no slice or power.
#[cfg(feature = "efr32mg24-pa10")]
pub(super) fn write_tx_power(ramplev: u8, rampctrl: u16) {
    // SAFETY: `MODEM.RAMPLEV`, a radio register: the level of all three
    // ramps.
    unsafe { write(REGS.modem + MODEM_RAMPLEV, u32::from_le_bytes([ramplev, ramplev, ramplev, 0])) }
    // SAFETY: `MODEM.RAMPCTRL`, a radio register.
    unsafe { write(REGS.modem + MODEM_RAMPCTRL, u32::from(rampctrl)) }
    // SAFETY: `RAC.PACTRL`, a radio register.
    unsafe { write(RAC_PACTRL, 0) }
}

/// `PACTRL` for TX on the MP PA: `TXPASELPREDRVREGVDDPA` only.
#[cfg(feature = "efr32mg24-pa10")]
pub(super) fn tx_state_power(_ddbm: i16) {
    // SAFETY: `RAC.PACTRL`, a radio register.
    unsafe { write(RAC_PACTRL, PACTRL_TX) }
}

/// Read-modify-write: the sequencer is clock-gated, the CPU is the only
/// writer of these registers.
fn set_bits(address: u32, bits: u32, on: bool) {
    // SAFETY: the callers pass radio registers.
    let value = unsafe { read(address) };
    // SAFETY: as for the read.
    unsafe { write(address, if on { value | bits } else { value & !bits }) }
}

/// Whether the MODEM's PA ramp is up (`RFSTATUS.MODRAMPUPDONE`).
fn ramp_up_done() -> bool {
    // SAFETY: `RAC.RFSTATUS`, a radio register.
    unsafe { read(RAC_RFSTATUS) & RFSTATUS_MODRAMPUPDONE != 0 }
}

/// Wait until the ramp is up (`done`) or down, at most [`PA_RAMP_US`].
fn wait_ramp(done: bool) {
    let deadline = Deadline::after_us(PA_RAMP_US);
    while ramp_up_done() != done {
        if deadline.expired() {
            return;
        }
    }
}

/// Busy-wait `us` microseconds.
fn delay_us(us: u32) {
    let deadline = Deadline::after_us(us);
    while !deadline.expired() {}
}

/// Power and ramp the PA up at the end of `TXWARM` (synthesizer locked,
/// state held). [`tx_state_power`] has loaded `PACTRL`.
pub(super) fn pa_ramp_up() {
    pa_prestage();
    delay_us(PA_PRESTAGE_US);
    pa_ramp();
}

/// Step 1 of [`pa_ramp_up`]: slices in reset, regulators up. The ramp
/// follows [`PA_PRESTAGE_US`] later (the interrupt Imm-Ack returns in
/// between).
pub(super) fn pa_prestage() {
    set_bits(RAC_PACTRL, PACTRL_SLICERST, true);
    // SAFETY: `MODEM.PADEBUG`, a radio register.
    unsafe { write(MODEM_PADEBUG, TX_PADEBUG) }
    // SAFETY: `RAC.TX`, a radio register.
    unsafe { write(RAC_TX, TX_PA_PRESTAGE) }
}

/// Steps 2 and 3 of [`pa_ramp_up`]: the ramp, then the steady PA.
fn pa_ramp() {
    let started = cycles();
    pa_ramp_start();
    pa_ramp_finish(started);
}

/// Start the ramp (step 2). [`pa_ramp_finish`] may follow up to
/// [`PA_RAMP_LEAD_US`] later without waiting.
pub(super) fn pa_ramp_start() {
    // SAFETY: `RAC.TX`, a radio register.
    unsafe { write(RAC_TX, TX_PA_RAMP) }
    set_bits(RAC_PACTRL, PACTRL_SLICERST, false);
    set_bits(RAC_PAENCTRL, PAENCTRL_PARAMP, true);
}

/// Wait out the ramp started at cycle stamp `started` (`MODRAMPUPDONE`, at
/// most [`PA_RAMP_US`], and at least the ramp clock), then the steady PA
/// (step 3).
pub(super) fn pa_ramp_finish(started: u32) {
    let elapsed = || cycles().wrapping_sub(started);
    while !ramp_up_done() && elapsed() < us_to_cycles(PA_RAMP_US) {}
    while elapsed() < us_to_cycles(PA_RAMP_CLK_US) {}
    // SAFETY: `RAC.TX`, a radio register.
    unsafe { write(RAC_TX, TX_PA_ON) }
}

/// Ramp the PA down in the held `TXPD` state; [`tx_done`] switches it off.
pub(super) fn pa_ramp_down() {
    // SAFETY: `RAC.TX`, a radio register.
    unsafe { write(RAC_TX, TX_PA_RAMP) }
    set_bits(RAC_PAENCTRL, PAENCTRL_PARAMP, false);
    wait_ramp(false);
}

/// End of a transmission, after [`pa_ramp_down`] or an aborted frame:
/// release `TXPD` and switch the HP PA off. Its regulators and bias left
/// at the [`TX`] values draw more than the WSTK AEM's 95 mA range with the
/// RSM off (measured on the BRD4187A), so the TX analog state must not
/// outlive the transmission even when no RX or idle state follows.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
pub(super) fn tx_done() {
    seq_release(Warm::TxPd);
    // SAFETY: `RAC.TX`, a radio register.
    unsafe { write(RAC_TX, TX_BLEED) }
    // SAFETY: `RAC.PAENCTRL`, a radio register.
    unsafe { write(RAC_PAENCTRL, PAENCTRL_IDLE) }
    set_bits(RAC_PACTRL, PACTRL_TX | PACTRL_SLICERST, false);
    // SAFETY: `MODEM.PADEBUG`, a radio register.
    unsafe { write(MODEM_PADEBUG, 0) }
    // SAFETY: `RAC.TX`, a radio register.
    unsafe { write(RAC_TX, IDLE.values[9]) }
    // SAFETY: `RAC.AGCOVERWRITE0`, a radio register.
    unsafe { write(RAC_AGCOVERWRITE0, IDLE.values[12]) }
    // SAFETY: `RAC.AGCOVERWRITE1`, a radio register.
    unsafe { write(RAC_AGCOVERWRITE1, IDLE.values[13]) }
    hfxo_tx(false);
}

/// The `SEQIF` flag of a held state.
const fn seqif(warm: Warm) -> u32 {
    match warm {
        Warm::Rx => RAC_SEQIF_RXWARM,
        Warm::Tx => RAC_SEQIF_TXWARM,
        Warm::TxPd => RAC_SEQIF_TXPD,
    }
}

/// Drop any stale state hand-shake.
pub(super) fn seq_init() {
    // SAFETY: the clear alias of `RAC.SEQIF`, a radio register.
    unsafe { write(REGS.rac + RAC_SEQIF + CLR, RAC_SEQIF_ALL) }
}

/// Release every state except the held ones.
pub(super) fn seq_service() {
    // Clear the host flag first so a state entered after the SEQIF read
    // re-raises the interrupt instead of being lost.
    // SAFETY: the clear alias of `RAC.IF`, a radio register.
    unsafe { write(REGS.rac + RAC_IF + CLR, RAC_IF_STATECHANGE) }
    // SAFETY: `RAC.SEQIF`, a radio register.
    let pending = unsafe { read(REGS.rac + RAC_SEQIF) } & RAC_SEQIF_ALL & !RAC_SEQIF_HELD;
    if pending != 0 {
        // SAFETY: the clear alias of `RAC.SEQIF`.
        unsafe { write(REGS.rac + RAC_SEQIF + CLR, pending) }
    }
}

/// Held states are always held on xG24.
#[inline(always)]
pub(super) const fn seq_arm(_warm: Warm) {}

/// Release a held state. `TXPD` is released until the RSM leaves it: the
/// `SEQIF` flag can rise just after `STATUS` shows the state (xG22), and a
/// lost clear would park the RSM there.
pub(super) fn seq_release(warm: Warm) {
    // SAFETY: the clear alias of `RAC.SEQIF`, a radio register.
    unsafe { write(REGS.rac + RAC_SEQIF + CLR, seqif(warm)) }
    if matches!(warm, Warm::TxPd) {
        let deadline = Deadline::after_us(20);
        while rac_state_raw() == RacState::TxPowerDown && !deadline.expired() {
            // SAFETY: as above.
            unsafe { write(REGS.rac + RAC_SEQIF + CLR, RAC_SEQIF_TXPD) }
        }
    }
}

/// The IR-calibration word RAIL writes to `MODEM.IRCALCOEFWR0` and `WR1`
/// from the DEVINFO words at [`DEVINFO_IRCAL`] (`first`) and
/// [`DEVINFO_IRCAL_ALT`] (`second`): an erased first word counts as 0, an
/// erased second word takes the first's value, and a first word of 0 takes
/// the second's. Both erased gives 0 (no image correction), not another
/// die's coefficients.
pub(super) const fn ircal_word(first: u32, second: u32) -> u32 {
    let primary = if first == u32::MAX { 0 } else { first };
    let fallback = if second == u32::MAX { primary } else { second };
    if primary == 0 { fallback } else { primary }
}

/// The 15-bit signed field of `value` at `shift`, times 2^14 (RAIL works on
/// the estimate scaled that way).
const fn dc_estimate(value: u32, shift: u32) -> i32 { value.strict_shr(shift).strict_shl(17).cast_signed() >> 3_u32 }

/// RAIL's offset code (0..=63) at which the DC estimate crosses zero, from
/// the estimates at code 16 (`low`) and code 48 (`high`) of one channel
/// (field at `shift` of `MODEM.DCESTI`): a six-step successive approximation
/// of `32 * (mid + slope + slope / 128) / slope`, where `slope` is
/// `low - high` and `mid` their mean, which is the zero crossing plus a
/// quarter code, rounded down. `None` unless the estimate falls with the
/// code (`slope > 0`), the only case the approximation is defined for.
pub(super) const fn pga_offset_code(low: u32, high: u32, shift: u32) -> Option<u32> {
    let (at_low, at_high) = (dc_estimate(low, shift), dc_estimate(high, shift));
    let mut slope = at_low.strict_sub(at_high);
    if slope <= 0_i32 {
        return None;
    }
    let mut rest = at_low.strict_add(at_high).strict_div(2_i32).strict_add(slope).strict_add(slope.strict_div(128_i32));
    let mut code = 0_u32;
    let mut bit = 0x20_u32;
    while bit != 0 {
        let next = rest.strict_sub(slope);
        if next >= 0_i32 {
            rest = next;
            code |= bit;
        }
        slope = slope.strict_div(2_i32);
        bit = bit.strict_shr(1);
    }
    Some(code)
}

/// Whether one channel's estimates (field at `shift` of `MODEM.DCESTI`) are
/// a measurement this driver applies: the estimate falls by at least
/// [`PGACAL_MIN_FALL`] and changes sign between the two codes, so the zero
/// crossing is interpolated between them, not extrapolated beyond them.
/// RAIL applies any result; this driver keeps the table's word otherwise.
const fn pga_channel_usable(low: u32, high: u32, shift: u32) -> bool {
    let (at_low, at_high) = (dc_estimate(low, shift) >> 14_u32, dc_estimate(high, shift) >> 14_u32);
    at_low.strict_sub(at_high) >= PGACAL_MIN_FALL && at_low >= 0_i32 && at_high <= 0_i32
}

/// The `PGACAL` word of the estimates at codes 16 (`low`) and 48 (`high`):
/// both channels' codes ([`pga_offset_code`]), `None` unless both channels
/// are usable ([`pga_channel_usable`]): a failed measurement, which keeps
/// the previous word.
pub(super) const fn pgacal_word(low: u32, high: u32) -> Option<u32> {
    if !pga_channel_usable(low, high, 0) || !pga_channel_usable(low, high, 15) {
        return None;
    }
    let (Some(in_phase), Some(quadrature)) = (pga_offset_code(low, high, 0), pga_offset_code(low, high, 15)) else {
        return None;
    };
    Some(quadrature.strict_shl(8) | in_phase)
}

/// The frozen DC estimate after [`PGACAL_ESTIMATE_US`] at offset `code`.
fn pga_estimate(code: u32) -> u32 {
    // SAFETY: `RAC.PGACAL`, a radio register.
    unsafe { write(RAC_PGACAL, code) }
    // SAFETY: the clear alias of `RAC.IFPGACTRL`, a radio register.
    unsafe { write(RAC_IFPGACTRL + CLR, IFPGACTRL_DCRSTEN) }
    delay_us(PGACAL_ESTIMATE_US);
    // SAFETY: the set alias of `MODEM.DCCOMP`, a radio register.
    unsafe { write(MODEM_DCCOMP + SET, DCCOMP_FREEZE) }
    delay_us(PGACAL_FREEZE_US);
    // SAFETY: `MODEM.DCESTI`, a radio register; reading has no side effect.
    let estimate = unsafe { read(MODEM_DCESTI) };
    // SAFETY: the clear alias of `MODEM.DCCOMP`.
    unsafe { write(MODEM_DCCOMP + CLR, DCCOMP_FREEZE) }
    estimate
}

/// RAIL's PGA DC-offset calibration, in the held `RXWARM` after the
/// synthesizer has locked (the RX analog state is applied). About 40 us of
/// busy-waiting, once per [`super::program_phy`]. Writes the measured
/// `RAC.PGACAL`, or puts the previous word (the table's) back when the
/// measurement is not usable ([`pgacal_word`]). Every override it makes is
/// undone, as RAIL undoes it.
pub(super) fn pga_calibrate() {
    // SAFETY: `RAC.PGACAL`, a radio register; reading has no side effect.
    let previous = unsafe { read(RAC_PGACAL) };
    // SAFETY: `MODEM.DCCOMP`, likewise.
    let dccomp = unsafe { read(MODEM_DCCOMP) };
    let setup = [
        (AGC_CTRL0 + CLR, AGC_CTRL0_PGACAL_CLEAR),
        (RAC_AGCOVERWRITE0, PGACAL_AGCOVERWRITE0),
        (RAC_AGCOVERWRITE1, PGACAL_AGCOVERWRITE1),
        (RAC_RFPATHEN0 + SET, RFPATHEN_PGACAL),
        (RAC_RFPATHEN1 + SET, RFPATHEN_PGACAL),
    ];
    for (address, value) in setup {
        // SAFETY: radio registers and their aliases.
        unsafe { write(address, value) }
    }
    delay_us(PGACAL_SETTLE_US);
    // SAFETY: the aliases of `RAC.IFPGACTRL`, a radio register.
    unsafe { write(RAC_IFPGACTRL + CLR, IFPGACTRL_DCCAL_FIELDS) }
    // SAFETY: as above.
    unsafe { write(RAC_IFPGACTRL + SET, IFPGACTRL_DCCAL) }
    let high = pga_estimate(PGACAL_HIGH);
    let low = pga_estimate(PGACAL_LOW);
    // SAFETY: `RAC.PGACAL`, a radio register.
    unsafe { write(RAC_PGACAL, PGACAL_MID) }
    let word = pgacal_word(low, high).unwrap_or(previous);
    let restore = [
        (RAC_PGACAL, word),
        (MODEM_DCCOMP, dccomp),
        (RAC_IFPGACTRL + CLR, IFPGACTRL_DCCALON),
        (RAC_RFPATHEN0 + CLR, RFPATHEN_PGACAL),
        (RAC_RFPATHEN1 + CLR, RFPATHEN_PGACAL),
        (RAC_AGCOVERWRITE0 + CLR, PGACAL_AGCOVERWRITE0_RELEASE),
        (RAC_AGCOVERWRITE1 + CLR, PGACAL_AGCOVERWRITE1_RELEASE),
    ];
    for (address, value) in restore {
        // SAFETY: radio registers and their aliases.
        unsafe { write(address, value) }
    }
}

/// The die's LO delay as it reads now: before the PHY is first programmed
/// it is the die's start-up value, which RAIL reads at its init and keeps
/// as the base of [`lo_delay`] (the PHY configuration never writes the
/// field: its `SYTRIM1` write keeps these bits).
pub(super) fn lo_delay_now() -> u8 {
    // SAFETY: `RAC.SYTRIM1`, a radio register; reading has no side effect.
    let sytrim1 = unsafe { read(RAC_SYTRIM1) };
    ((sytrim1 & SYTRIM1_LO_DELAY) >> SYTRIM1_LO_DELAY_SHIFT).truncate()
}

/// RAIL's 20 dBm LO delay at the die temperature `centi_celsius` (0.01 °C)
/// for the start-up value `base`: RAIL's sequencer, on the 20 dBm PA, adds
/// [`LO_DELAY_BANDS`] for the band of the whole-kelvin temperature (clamped
/// to 213..=418 K) and folds a sum of 8 or more down by 5 and a negative
/// one up by 5, at every synthesizer start; the field keeps that value
/// after the VCO calibration. For the captured die (base 6) that is 6 from
/// -7 to 56 °C, 5 from 57 °C, 4 from 89 °C and 7 below -7 °C.
#[cfg(any(test, not(any(feature = "efr32mg24-pa10", feature = "fixed-lo-delay"))))]
pub(super) const fn lo_delay(base: u8, centi_celsius: i16) -> u32 {
    let kelvin = i32::from(centi_celsius).strict_add(27_315).div_euclid(100);
    let clamped = if kelvin < 213_i32 {
        213_i32
    } else if kelvin > 418_i32 {
        418_i32
    } else {
        kelvin
    };
    let band = (clamped.strict_sub(202) >> 5_u32).cast_unsigned();
    let offset = if let Some(&offset) = LO_DELAY_BANDS.get(band.saturating_cast::<usize>()) { offset } else { 0_i32 };
    let delay = i32::from(base).strict_add(offset);
    let folded = if delay >= 8_i32 {
        delay.strict_sub(5)
    } else if delay < 0_i32 {
        delay.strict_add(5)
    } else {
        delay
    };
    folded.cast_unsigned()
}

/// Set the 20 dBm LO delay to [`lo_delay`] (`base`, `centi_celsius`) before a
/// warm-up: a read-modify-write of `RAC.SYTRIM1` when the value changes.
/// The 10 dBm PA's sequencer does not move it, and `fixed-lo-delay` keeps
/// the table's value, for an A/B comparison.
#[cfg(not(any(feature = "efr32mg24-pa10", feature = "fixed-lo-delay")))]
pub(super) fn set_lo_delay(base: u8, centi_celsius: i16) {
    // SAFETY: `RAC.SYTRIM1`, a radio register; reading has no side effect.
    let value = unsafe { read(RAC_SYTRIM1) };
    let next = (value & !SYTRIM1_LO_DELAY) | (lo_delay(base, centi_celsius) << SYTRIM1_LO_DELAY_SHIFT);
    if next != value {
        // SAFETY: as for the read; RAIL's sequencer writes the same field.
        unsafe { write(RAC_SYTRIM1, next) }
    }
}

/// The 10 dBm PA, or `fixed-lo-delay`: the table's LO delay stays.
#[cfg(any(feature = "efr32mg24-pa10", feature = "fixed-lo-delay"))]
pub(super) const fn set_lo_delay(_base: u8, _centi_celsius: i16) {}
