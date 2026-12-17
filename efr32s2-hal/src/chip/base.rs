//! Values from the GSDK 4.5.0 device header (`efr32mg24a410f1536im48.h`,
//! `*_S_BASE`): the secure aliases, which the HAL uses throughout.

/// BURAM, the backup RAM's 32 retention registers.
#[cfg(feature = "efr32mg24")]
pub const BURAM: u32 = 0x4008_0000;
/// CMU, the clock management unit (same address on every Series 2 die).
pub const CMU: u32 = 0x4000_8000;
/// EMU, the energy management unit (same address on every Series 2 die).
pub const EMU: u32 = 0x4000_4000;
/// GPIO (same address on every Series 2 die).
pub const GPIO: u32 = 0x4003_C000;
/// HFXO0, the high-frequency crystal oscillator.
#[cfg(feature = "efr32mg24")]
pub const HFXO0: u32 = 0x4A00_4000;
/// I2C0.
#[cfg(feature = "efr32mg24")]
pub const I2C0: u32 = 0x4B00_0000;
/// xG24 replaces the RTCC with SYSRTC0.
#[cfg(feature = "efr32mg24")]
pub const SYSRTC0: u32 = 0x400A_8000;
/// xG24 has a single USART; `EUSART0/1` are a different block.
#[cfg(feature = "efr32mg24")]
pub const USART0: u32 = 0x4005_C000;
/// WDOG0, the first watchdog.
#[cfg(feature = "efr32mg24")]
pub const WDOG0: u32 = 0x4B00_4000;
