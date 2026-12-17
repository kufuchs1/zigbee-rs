//! Per-chip constants for the EFR32 Series 2 devices served by this crate.
//!
//! Every value here was checked against the GSDK 4.5.0 device headers
//! (`platform/Device/SiliconLabs/EFR32MG24/Include`). Only addresses that
//! differ between the Series 2 dies are selected by chip feature; the shared
//! ones live in the modules that use them. Another xG2x die adds its variant
//! of each feature-gated item (docs/PORTING.md; the xG21/xG22 values are in
//! this file at commit 09c8223).

/// Secure-alias peripheral bases that differ between the dies.
pub mod base;
/// GPIO peripheral-route register offsets (relative to `GPIO` base).
pub mod route;

/// The die this build of the crate serves.
#[cfg(feature = "efr32mg24")]
pub const CHIP: Chip = Chip::Mg24;

/// Smallest main flash of the EFR32MG24 family (F768); the F1536 parts
/// report their size through [`crate::flash::device_flash_capacity`].
#[cfg(feature = "efr32mg24")]
pub const FLASH_SIZE: u32 = 768 * 1024;

/// Bus address of main-flash offset 0 (`FLASH_BASE`). [`crate::flash`]
/// offsets are relative to it.
#[cfg(feature = "efr32mg24")]
pub const FLASH_BASE: u32 = 0x0800_0000;

/// Usable SRAM at `0x2000_0000`.
#[cfg(feature = "efr32mg24")]
pub const RAM_SIZE: u32 = 256 * 1024;

/// xG24 `CMU_CLKEN1` radio bits.
///
/// AGC, MODEM, RFCRC, FRC, PROTIMER, RAC, SYNTH, RFSCRATCHPAD (0..=7),
/// RFMAILBOX (9), BUFC (11), RFECA0/1 (25, 26) and ECAIFADC (28). Taken from
/// the header bit names; which of them RAIL actually opens has not been
/// captured on an xG24 yet.
#[cfg(feature = "efr32mg24")]
pub const CLKEN1_RADIO_MASK: u32 = 0xFF | (1 << 9) | (1 << 11) | (1 << 25) | (1 << 26) | (1 << 28);

/// Bus clocks the HAL enables at [`crate::peripherals::Peripherals::take`].
pub const BASE_BUS_CLOCKS: [BusClock; 4] = [BusClock::GPIO, BusClock::HFXO0, BusClock::SYSCFG, BusClock::MSC];

/// Which Series 2 die the crate was built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Chip {
    /// EFR32MG24 (xG24, Series 2 config 4): 10 or 20 dBm PA, 256 KiB SRAM,
    /// flash at `0x0800_0000`, `CLKEN0/1` bus-clock gates, SYSRTC instead of
    /// RTCC, one USART plus two EUSARTs.
    #[cfg(feature = "efr32mg24")]
    Mg24,
}

/// CMU bus-clock gates.
///
/// xG22 and xG24 gate every peripheral bus clock in `CMU_CLKEN0/1` (reset
/// value 0) at die-specific bit positions; xG21 has no gates, so
/// [`enable`](crate::clock::enable_bus) is a no-op there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusClock {
    /// Bit position in the register.
    bit:      u8,
    /// `0` for `CMU_CLKEN0`, `1` for `CMU_CLKEN1`.
    register: u8,
}

impl BusClock {
    /// The backup RAM's retention registers (`_CMU_CLKEN0_BURAM_SHIFT`).
    #[cfg(feature = "efr32mg24")]
    pub const BURAM: Self = Self::clken0(28);
    #[cfg(feature = "efr32mg24")]
    pub const DCDC: Self = Self::clken0(31);
    #[cfg(feature = "efr32mg24")]
    pub const EUSART0: Self = Self::clken1(22);
    #[cfg(feature = "efr32mg24")]
    pub const EUSART1: Self = Self::clken1(23);
    /// The general-purpose CRC unit (`_CMU_CLKEN0_GPCRC_SHIFT`).
    #[cfg(feature = "efr32mg24")]
    pub const GPCRC: Self = Self::clken0(3);
    #[cfg(feature = "efr32mg24")]
    pub const GPIO: Self = Self::clken0(26);
    #[cfg(feature = "efr32mg24")]
    pub const HFXO0: Self = Self::clken0(20);
    #[cfg(feature = "efr32mg24")]
    pub const I2C0: Self = Self::clken0(14);
    #[cfg(feature = "efr32mg24")]
    pub const IADC0: Self = Self::clken0(10);
    /// LDMA and LDMAXBAR (`_CMU_CLKEN0_LDMA/LDMAXBAR_SHIFT`, xG22 and xG24).
    pub const LDMA: Self = Self::clken0(0);
    pub const LDMAXBAR: Self = Self::clken0(1);
    #[cfg(feature = "efr32mg24")]
    pub const LFRCO: Self = Self::clken0(22);
    #[cfg(feature = "efr32mg24")]
    pub const LFXO: Self = Self::clken0(23);
    #[cfg(feature = "efr32mg24")]
    pub const MSC: Self = Self::clken1(16);
    /// The radio's AES block (`_CMU_CLKEN0_RADIOAES_SHIFT`).
    #[cfg(feature = "efr32mg24")]
    pub const RADIOAES: Self = Self::clken0(2);
    /// SYSRTC0, the xG24 replacement of the RTCC (named `RTCC` here so the
    /// time base keeps one name across dies).
    #[cfg(feature = "efr32mg24")]
    pub const RTCC: Self = Self::clken0(30);
    #[cfg(feature = "efr32mg24")]
    pub const SEMAILBOXHOST: Self = Self::clken1(10);
    #[cfg(feature = "efr32mg24")]
    pub const SMU: Self = Self::clken1(14);
    #[cfg(feature = "efr32mg24")]
    pub const SYSCFG: Self = Self::clken0(16);
    // xG24 (`efr32mg24_cmu.h`, `_CMU_CLKEN0/1_*_SHIFT`).
    #[cfg(feature = "efr32mg24")]
    pub const TIMER0: Self = Self::clken0(4);
    #[cfg(feature = "efr32mg24")]
    pub const USART0: Self = Self::clken0(9);
    #[cfg(feature = "efr32mg24")]
    pub const WDOG0: Self = Self::clken0(13);

    /// The gate at `bit` of `CMU_CLKEN0`.
    const fn clken0(bit: u8) -> Self { Self { bit, register: 0 } }

    /// The gate at `bit` of `CMU_CLKEN1`.
    const fn clken1(bit: u8) -> Self { Self { bit, register: 1 } }

    /// Whether the gate is in `CMU_CLKEN1` rather than `CMU_CLKEN0`.
    pub(crate) const fn in_clken1(self) -> bool { self.register == 1 }

    /// The gate's bit in its register.
    pub(crate) const fn mask(self) -> u32 { 1_u32.strict_shl(self.bit.widen()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xg24_header_values() {
        // offsetof()/`_SHIFT` values from GSDK 4.5.0 efr32mg24a410f1536im48.h,
        // efr32mg24_cmu.h and efr32mg24_gpio.h.
        assert_eq!(FLASH_BASE, 0x0800_0000);
        assert_eq!(RAM_SIZE, 0x0004_0000);
        assert_eq!(base::USART0, 0x4005_C000);
        assert_eq!(base::HFXO0, 0x4A00_4000);
        assert_eq!(base::SYSRTC0, 0x400A_8000);
        // efr32mg24a410f1536im48.h BURAM_S_BASE; efr32mg24_cmu.h
        // CMU_CLKEN0_BURAM (0x1UL << 28).
        assert_eq!(base::BURAM, 0x4008_0000);
        assert_eq!((BusClock::BURAM.register, BusClock::BURAM.mask()), (0, 1 << 28_u32));
        assert_eq!(route::USART0_ROUTEEN, 0x720);
        let clken0: u32 =
            [BusClock::GPIO, BusClock::HFXO0, BusClock::SYSCFG].iter().map(|clock| 1_u32 << clock.bit).sum();
        assert_eq!(clken0, (1_u32 << 26_u32) | (1_u32 << 20_u32) | (1_u32 << 16_u32));
        assert_eq!((BusClock::USART0.register, BusClock::USART0.bit), (0, 9));
        assert_eq!((BusClock::MSC.register, BusClock::MSC.bit), (1, 16));
        // efr32mg24_cmu.h: CMU_CLKEN0_RADIOAES (0x1UL << 2).
        assert_eq!(BusClock::RADIOAES.mask(), 0x4);
        assert!(!BusClock::RADIOAES.in_clken1());
        // efr32mg24_cmu.h: CMU_CLKEN0_GPCRC (0x1UL << 3).
        assert_eq!(BusClock::GPCRC.mask(), 0x8);
        assert!(!BusClock::GPCRC.in_clken1());
        assert_eq!(CLKEN1_RADIO_MASK & (1_u32 << 10_u32), 0, "SE mailbox is not radio");
    }
}
