//! Values from the GSDK 4.5.0 `efr32mg24_gpio.h` (`GPIO_TypeDef` offsets).

/// `GPIO.FRCROUTE.ROUTEEN`: the pins of the FRC's packet trace (`DCLK`,
/// `DFRAME`, `DOUT`).
#[cfg(feature = "efr32mg24")]
pub const FRC_ROUTEEN: u32 = 0x4D4;
/// `GPIO.I2C0ROUTE.ROUTEEN`: SCL and SDA of I2C0.
#[cfg(feature = "efr32mg24")]
pub const I2C0_ROUTEEN: u32 = 0x4E8;
/// `GPIO.USART0ROUTE.ROUTEEN`: the pins of USART0.
#[cfg(feature = "efr32mg24")]
pub const USART0_ROUTEEN: u32 = 0x720;
