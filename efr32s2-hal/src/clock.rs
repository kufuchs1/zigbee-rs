//! EFR32 Series 2 HFXO, system-clock and bus-clock setup.
//!
//! This implements the subset needed by the supported boards: crystal mode
//! at 38.4 MHz (39 MHz on xG24 boards with `hfxo-39mhz`), divide-by-one
//! HCLK/PCLK, and the GSDK `CMU_HFXOINIT_DEFAULT` values. The HFXO bus clock
//! is gated in `CMU_CLKEN0`, which must be opened first.
//!
//! xG24 (config 4) differs from Series 2 configs 1 and 2 (GSDK 4.5.0
//! `efr32mg24_hfxo.h`, `em_cmu.c` `CMU_HFXOInit`, `sl_device_init_hfxo_s2.c`):
//! the block moved to `0x4A00_4000`, `CTRL.FORCEEN`/`DISONDEMAND` are bits
//! 16/24, there is no `FSMLOCK`/`MANUALOVERRIDE` but a `STATUS.SYNCBUSY` to
//! wait for, the XO tuning capacitance is the XI value plus 40 (internal load
//! imbalance), and 20 dBm-PA parts use the fixed capacitor on XO only
//! ([PM-5131]). The xG24 sequence is built from those sources and is not yet
//! hardware-proven.

#[cfg(feature = "efr32mg24")]
use crate::chip::CLKEN1_RADIO_MASK;
use crate::{
    chip::{BusClock, base},
    mmio::Register,
};

/// `CMU_LOCK`: writing [`CMU_LOCK_UNLOCK`] opens the CMU registers.
const CMU_LOCK: Register = Register::new(base::CMU + 0x010);
/// `CMU_SYSCLKCTRL`: the SYSCLK source and the HCLK/PCLK prescalers.
const CMU_SYSCLKCTRL: Register = Register::new(base::CMU + 0x070);
/// `CMU_CLKEN0`: the first bank of bus-clock gates.
#[cfg(feature = "efr32mg24")]
const CMU_CLKEN0: Register = Register::new(base::CMU + 0x064);
/// `CMU_CLKEN1`: the second bank of bus-clock gates.
#[cfg(feature = "efr32mg24")]
const CMU_CLKEN1: Register = Register::new(base::CMU + 0x068);
/// `CMU_RADIOCLKCTRL`: the radio clock tree (the same offset on every
/// Series 2 die).
const CMU_RADIOCLKCTRL: Register = Register::new(base::CMU + 0x280);

/// `HFXO_XTALCFG`: start-up timeouts and core bias.
const HFXO_XTALCFG: Register = Register::new(base::HFXO0 + 0x010);
/// `HFXO_XTALCTRL`: steady-state core bias and tuning capacitance.
const HFXO_XTALCTRL: Register = Register::new(base::HFXO0 + 0x018);
/// `HFXO_CFG`: crystal or external-clock mode.
const HFXO_CFG: Register = Register::new(base::HFXO0 + 0x020);
/// `HFXO_CTRL`: forcing and on-demand control.
const HFXO_CTRL: Register = Register::new(base::HFXO0 + 0x028);
/// `HFXO_STATUS`: ready and enable status.
const HFXO_STATUS: Register = Register::new(base::HFXO0 + 0x058);
/// `HFXO_LOCK`: writing [`HFXO_LOCK_UNLOCK`] opens the HFXO registers.
const HFXO_LOCK: Register = Register::new(base::HFXO0 + 0x080);

/// `CMU_LOCK.LOCKKEY` unlock code.
const CMU_LOCK_UNLOCK: u32 = 0x93F7;
/// `CMU_SYSCLKCTRL.CLKSEL`.
const CMU_SYSCLKCTRL_CLKSEL_MASK: u32 = 0x7;
/// `CMU_SYSCLKCTRL.CLKSEL` FSRCO, the reset source.
const CMU_SYSCLKCTRL_CLKSEL_FSRCO: u32 = 0x1;
/// `CMU_SYSCLKCTRL.CLKSEL` HFXO.
const CMU_SYSCLKCTRL_CLKSEL_HFXO: u32 = 0x3;
/// `CMU_SYSCLKCTRL.PCLKPRESC` (0: PCLK = HCLK).
const CMU_SYSCLKCTRL_PCLKPRESC_MASK: u32 = 1 << 10;
/// `CMU_SYSCLKCTRL.HCLKPRESC` (0: HCLK = SYSCLK).
const CMU_SYSCLKCTRL_HCLKPRESC_MASK: u32 = 0x3 << 12;
/// `CMU_RADIOCLKCTRL.EN`.
const CMU_RADIOCLKCTRL_EN: u32 = 1;

/// `HFXO_LOCK.LOCKKEY` unlock code.
const HFXO_LOCK_UNLOCK: u32 = 0x580E;
/// xG24 `CTRL.FORCEEN`: run the oscillator without a request.
#[cfg(feature = "efr32mg24")]
const HFXO_CTRL_FORCEEN: u32 = 1 << 16;
/// xG24 `CTRL.DISONDEMAND`: ignore clock requests.
#[cfg(feature = "efr32mg24")]
const HFXO_CTRL_DISONDEMAND: u32 = 1 << 24;
/// xG24 `CTRL.DISONDEMANDBUFOUT` (set with `DISONDEMAND` while stopping).
#[cfg(feature = "efr32mg24")]
const HFXO_CTRL_DISONDEMANDBUFOUT: u32 = 1 << 26;
/// xG24 `CTRL.EM23ONDEMAND` (cleared when locking, GSDK default false).
#[cfg(feature = "efr32mg24")]
const HFXO_CTRL_EM23ONDEMAND: u32 = 1 << 3;
/// `CTRL.FORCEXI2GNDANA`: grounds the XI pin.
const HFXO_CTRL_FORCEXI2GNDANA: u32 = 1 << 4;
/// `CTRL.FORCEXO2GNDANA`: grounds the XO pin.
const HFXO_CTRL_FORCEXO2GNDANA: u32 = 1 << 5;
/// `STATUS.RDY`: the oscillator is ready.
const HFXO_STATUS_RDY: u32 = 1 << 0;
/// `STATUS.COREBIASOPTRDY`: the core-bias optimization finished.
const HFXO_STATUS_COREBIASOPTRDY: u32 = 1 << 1;
/// `STATUS.ENS`: the oscillator is enabled.
const HFXO_STATUS_ENS: u32 = 1 << 16;
/// xG24: register writes still crossing into the HFXO clock domain.
#[cfg(feature = "efr32mg24")]
const HFXO_STATUS_SYNCBUSY: u32 = 1 << 30;

/// `XTALCFG.TIMEOUTSTEADY`.
const HFXO_XTALCFG_TIMEOUTSTEADY_MASK: u32 = 0xF << 20;
/// `XTALCFG.TIMEOUTSTEADY` 2: the 83 us steady-state timeout.
const HFXO_XTALCFG_TIMEOUTSTEADY_83US: u32 = 2 << 20;
/// The `XTALCTRL` fields [`steady_xtalctrl`] sets.
const HFXO_XTALCTRL_CONFIG_MASK: u32 = 0x0FFF_FFFF;
/// `XTALCTRL.SKIPCOREBIASOPT`: keep the optimized core bias.
const HFXO_XTALCTRL_SKIPCOREBIASOPT: u32 = 1 << 31;
/// `CFG.MODE`, `CFG.ENXIDCBIASANA` and `CFG.SQBUFSCHTRGANA`.
const HFXO_CFG_CONFIG_MASK: u32 = (1 << 0) | (1 << 2) | (1 << 3);
/// `CFG` in crystal mode.
const HFXO_CFG_XTAL: u32 = 0;

/// xG24 `CMU_HFXOCTuneDeltaGet()`: XO = XI + 40, clamped to 255.
#[cfg(feature = "efr32mg24")]
const CTUNE_XO_DELTA: u8 = 40;
/// xG24 `CMU_HFXOINIT_CTUNEFIXANA_DEFAULT`: fixed capacitor on XO only for
/// 20 dBm-PA parts ([PM-5131]).
#[cfg(feature = "efr32mg24-pa20")]
const CTUNEFIXANA: u32 = 2;
/// xG24 `CMU_HFXOINIT_CTUNEFIXANA_DEFAULT`: fixed capacitor on both pins
/// for parts without the 20 dBm PA.
#[cfg(all(feature = "efr32mg24", not(feature = "efr32mg24-pa20")))]
const CTUNEFIXANA: u32 = 3;
/// `XTALCTRL.COREBIASANA` 60, the GSDK default.
const COREBIASANA: u32 = 0x3C;

/// Crystal frequency this build supports (38.4 MHz).
#[cfg(not(feature = "hfxo-39mhz"))]
pub const HFXO_HZ: u32 = 38_400_000;
/// Crystal frequency this build supports (`hfxo-39mhz`: 39 MHz).
#[cfg(feature = "hfxo-39mhz")]
pub const HFXO_HZ: u32 = 39_000_000;

/// Bound on every oscillator and clock-switch wait.
const STARTUP_TIMEOUT_ITERATIONS: u32 = 2_000_000;

/// Board-provided crystal configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_structs, reason = "kufuchs1/pmg24_rust (board crate) builds it with a struct literal")]
pub struct HfxoConfig {
    /// Tuning capacitance of the XI pin (`CTUNEXIANA`, 0..=255).
    pub ctune:        u16,
    /// The crystal's frequency; must be [`HFXO_HZ`].
    pub frequency_hz: u32,
}

/// Why [`ClockControl::configure_hfxo`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(clippy::module_name_repetitions, reason = "public name used by kufuchs1/pmg24_rust (board crate)")]
pub enum ClockError {
    /// `ctune` is above 255.
    CtuneOutOfRange,
    /// SYSCLK did not switch to the FSRCO.
    FsrcoSelectTimeout,
    /// SYSCLK did not switch to the HFXO, or the HFXO did not stay ready.
    HfxoSelectTimeout,
    /// The HFXO did not become ready.
    HfxoStartTimeout,
    /// The HFXO did not stop.
    HfxoStopTimeout,
    /// The HFXO registers did not unlock.
    HfxoUnlockTimeout,
    /// The crystal is not [`HFXO_HZ`].
    UnsupportedFrequency,
}

/// Marker proving that the declared system clock was selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemClocks {
    /// HCLK in Hz.
    hclk_hz: u32,
}

/// Exclusive clock-control token.
#[expect(clippy::module_name_repetitions, reason = "public name used by kufuchs1/pmg24_rust (board crate)")]
pub struct ClockControl {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

impl SystemClocks {
    /// HCLK in Hz.
    #[inline]
    #[must_use = "the frequency is only read"]
    pub const fn hclk_hz(self) -> u32 { self.hclk_hz }
}

impl ClockControl {
    /// Configure and select the crystal ([`HFXO_HZ`]) as HCLK and PCLK.
    ///
    /// # Errors
    ///
    /// [`ClockError::UnsupportedFrequency`] or
    /// [`ClockError::CtuneOutOfRange`] for a configuration this build cannot
    /// use (nothing is changed then), or the timeout of the step that did
    /// not finish.
    #[inline]
    pub fn configure_hfxo(&mut self, config: HfxoConfig) -> Result<SystemClocks, ClockError> {
        if config.frequency_hz != HFXO_HZ {
            return Err(ClockError::UnsupportedFrequency);
        }
        let ctune = u8::try_from(config.ctune).map_err(|_overflow| ClockError::CtuneOutOfRange)?;

        enable_bus(BusClock::HFXO0);
        CMU_LOCK.write(CMU_LOCK_UNLOCK);

        // FSRCO is the reset SYSCLK source and remains available. Move there
        // before touching HFXO analog settings, including when a resident
        // bootloader entered with HFXO selected.
        select_system_clock(CMU_SYSCLKCTRL_CLKSEL_FSRCO);
        wait(CMU_SYSCLKCTRL, CMU_SYSCLKCTRL_CLKSEL_MASK, CMU_SYSCLKCTRL_CLKSEL_FSRCO, ClockError::FsrcoSelectTimeout)?;

        HFXO_LOCK.write(HFXO_LOCK_UNLOCK);
        #[cfg(feature = "efr32mg24")]
        HFXO_CTRL.set().write(HFXO_CTRL_DISONDEMAND | HFXO_CTRL_DISONDEMANDBUFOUT);
        HFXO_CTRL.clear().write(HFXO_CTRL_FORCEEN);
        wait(HFXO_STATUS, HFXO_STATUS_ENS, 0, ClockError::HfxoStopTimeout)?;
        #[cfg(feature = "efr32mg24")]
        wait(HFXO_STATUS, HFXO_STATUS_SYNCBUSY, 0, ClockError::HfxoStopTimeout)?;

        // GSDK CMU_HFXOINIT_DEFAULT for Series-2 config 1:
        // 416 us CBLSP timeout, 833 us first-lock timeout, startup bias
        // 32/32, no startup CTUNE offset.
        HFXO_XTALCFG.write(initial_xtalcfg());
        HFXO_XTALCTRL.modify(HFXO_XTALCTRL_CONFIG_MASK, steady_xtalctrl(ctune));
        HFXO_CFG.modify(HFXO_CFG_CONFIG_MASK, HFXO_CFG_XTAL);
        #[cfg(feature = "efr32mg24")]
        HFXO_CTRL.modify(
            HFXO_CTRL_FORCEEN
                | HFXO_CTRL_DISONDEMAND
                | HFXO_CTRL_EM23ONDEMAND
                | HFXO_CTRL_FORCEXI2GNDANA
                | HFXO_CTRL_FORCEXO2GNDANA,
            HFXO_CTRL_FORCEEN,
        );

        #[cfg(feature = "efr32mg24")]
        let ready = HFXO_STATUS_RDY | HFXO_STATUS_COREBIASOPTRDY | HFXO_STATUS_ENS;
        wait(HFXO_STATUS, ready, ready, ClockError::HfxoStartTimeout)?;

        // Finish the first-lock optimization, then use the shorter 83 us
        // timeout and retain the optimized core-bias value.
        HFXO_CTRL.set().write(HFXO_CTRL_DISONDEMAND);
        HFXO_XTALCFG.modify(HFXO_XTALCFG_TIMEOUTSTEADY_MASK, HFXO_XTALCFG_TIMEOUTSTEADY_83US);
        HFXO_XTALCTRL.set().write(HFXO_XTALCTRL_SKIPCOREBIASOPT);
        HFXO_CTRL.clear().write(HFXO_CTRL_DISONDEMAND);

        // 38.4 MHz is below the config-1 40 MHz zero-wait-state limit for
        // flash and below the 50 MHz zero-wait-state SRAM limit. The MSC
        // read wait states are left at their reset value on every die (xG24
        // resets to `READCTRL.MODE` = WS1, valid up to 80 MHz).
        select_system_clock(CMU_SYSCLKCTRL_CLKSEL_HFXO);
        wait(CMU_SYSCLKCTRL, CMU_SYSCLKCTRL_CLKSEL_MASK, CMU_SYSCLKCTRL_CLKSEL_HFXO, ClockError::HfxoSelectTimeout)?;

        // SYSCLK now supplies the hardware request, so software no longer
        // needs to force the oscillator.
        HFXO_CTRL.clear().write(HFXO_CTRL_FORCEEN);
        let running = HFXO_STATUS_RDY | HFXO_STATUS_ENS;
        wait(HFXO_STATUS, running, running, ClockError::HfxoSelectTimeout)?;

        Ok(SystemClocks { hclk_hz: config.frequency_hz })
    }

    /// The token, handed out once by
    /// [`crate::peripherals::Peripherals::take`].
    pub(crate) const fn new() -> Self { Self { _private: () } }
}

/// Open one peripheral bus clock (`CMU_CLKEN0/1`).
#[inline]
pub fn enable_bus(clock: BusClock) {
    #[cfg(feature = "efr32mg24")]
    {
        let register = if clock.in_clken1() { CMU_CLKEN1 } else { CMU_CLKEN0 };
        CMU_LOCK.write(CMU_LOCK_UNLOCK);
        register.set().write(clock.mask());
    }
}

/// Open the radio-subsystem bus clocks and enable the radio clock tree.
///
/// The radio bits of `CMU_CLKEN1` ([`crate::chip::CLKEN1_RADIO_MASK`]) plus
/// `RADIOCLKCTRL.EN`, matching what RAIL's `CMU_ClockEnable(cmuClock_RFECA…)`
/// path leaves set. Any FRC access before `CMU_RADIOCLKCTRL.EN` is set is a
/// precise bus fault.
#[inline]
pub fn enable_radio_clocks() {
    CMU_LOCK.write(CMU_LOCK_UNLOCK);
    #[cfg(feature = "efr32mg24")]
    CMU_CLKEN1.set().write(CLKEN1_RADIO_MASK);
    CMU_RADIOCLKCTRL.set().write(CMU_RADIOCLKCTRL_EN);
}

/// The first-lock `XTALCFG`: `TIMEOUTCBLSB` 11, `TIMEOUTSTEADY` 11,
/// `COREBIASSTARTUP` 32, `COREBIASSTARTUPI` 32.
const fn initial_xtalcfg() -> u32 { (11 << 24) | (11 << 20) | (32 << 6) | 32 }

/// The steady-state `XTALCTRL` for an XI tuning value of `ctune`:
/// `COREDGENANA` none, `CTUNEFIXANA` per PA, `CTUNEXIANA` `ctune`,
/// `CTUNEXOANA` `ctune + 40` (`sl_device_init_hfxo_s2.c`), `COREBIASANA`
/// 60.
#[cfg(feature = "efr32mg24")]
const fn steady_xtalctrl(ctune: u8) -> u32 {
    let xo = u32::from(ctune.saturating_add(CTUNE_XO_DELTA));
    (CTUNEFIXANA << 24_u32) | (xo << 16_u32) | (u32::from(ctune) << 8_u32) | COREBIASANA
}

/// Switch SYSCLK to `source` with HCLK and PCLK undivided.
fn select_system_clock(source: u32) {
    CMU_SYSCLKCTRL
        .modify(CMU_SYSCLKCTRL_CLKSEL_MASK | CMU_SYSCLKCTRL_PCLKPRESC_MASK | CMU_SYSCLKCTRL_HCLKPRESC_MASK, source);
}

/// Wait until the bits in `mask` of `register` read `expected`; `error`
/// after [`STARTUP_TIMEOUT_ITERATIONS`] reads.
fn wait(register: Register, mask: u32, expected: u32, error: ClockError) -> Result<(), ClockError> {
    if register.wait(mask, expected, STARTUP_TIMEOUT_ITERATIONS) { Ok(()) } else { Err(error) }
}

#[cfg(test)]
mod tests {
    use super::{ClockControl, ClockError, HFXO_HZ, HfxoConfig};
    #[cfg(feature = "efr32mg24")]
    use super::{HFXO_CTRL, HFXO_CTRL_DISONDEMAND, HFXO_CTRL_FORCEEN, initial_xtalcfg, steady_xtalctrl};

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn gsdk_config_four_defaults_are_encoded_exactly() {
        // XTALCFG reset value of efr32mg24_hfxo.h equals the init value.
        assert_eq!(initial_xtalcfg(), 0x0BB0_0820, "XTALCFG");
        // RF-BM-MG24B1 datasheet CTUNE 92: XI 92 (0x5C), XO 132 (0x84).
        #[cfg(feature = "efr32mg24-pa10")]
        assert_eq!(steady_xtalctrl(92), 0x0384_5C3C, "XTALCTRL with the 10 dBm PA");
        #[cfg(feature = "efr32mg24-pa20")]
        assert_eq!(steady_xtalctrl(92), 0x0284_5C3C, "XTALCTRL with the 20 dBm PA");
        // XO saturates at 255.
        assert_eq!((steady_xtalctrl(250) >> 16_u32) & 0xFF, 0xFF, "XO saturates");
        assert_eq!(HFXO_CTRL.address(), 0x4A00_4028, "HFXO_CTRL");
        assert_eq!((HFXO_CTRL_FORCEEN, HFXO_CTRL_DISONDEMAND), (0x1_0000, 0x100_0000), "CTRL bits");
    }

    #[test]
    fn board_clock_contract_is_narrow() {
        let mut clocks = ClockControl::new();
        assert_eq!(
            clocks.configure_hfxo(HfxoConfig { frequency_hz: 80_000_000, ctune: 133 }),
            Err(ClockError::UnsupportedFrequency),
            "only the build's crystal"
        );
        assert_eq!(
            clocks.configure_hfxo(HfxoConfig { frequency_hz: HFXO_HZ, ctune: 256 }),
            Err(ClockError::CtuneOutOfRange),
            "CTUNE is eight bits"
        );
    }
}
