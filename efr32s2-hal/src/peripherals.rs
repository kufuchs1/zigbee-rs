//! Exclusive ownership tokens for the EFR32 Series 2 peripherals used by the
//! BSP.

use crate::{
    chip::BASE_BUS_CLOCKS,
    clock::{self, enable_bus},
    flash,
    gpio::Gpio,
    i2c,
    ldma::Ldma,
    radio,
    rtcc,
    usart::{Instance, Usart},
    watchdog::WdogToken,
};
use core::sync::atomic::{AtomicBool, Ordering};

/// Set by the first [`Peripherals::take`]; never cleared.
static TAKEN: AtomicBool = AtomicBool::new(false);

/// Uniquely owned chip resources.
///
/// The board support crate consumes this value and turns it into narrower
/// board-level resources. In particular, there is only one internal-flash
/// owner, so the two persistence formats cannot alias the MSC concurrently.
#[non_exhaustive]
pub struct Peripherals {
    /// The clock tree (HFXO, HCLK).
    pub clocks: clock::Control,
    /// The internal flash (MSC).
    pub flash:  flash::Flash,
    /// The GPIO pins.
    pub gpio:   Gpio,
    /// I2C0.
    pub i2c0:   i2c::Token,
    /// LDMA controller and crossbar (the host UART receiver's).
    pub ldma:   Ldma,
    /// The 2.4 GHz radio.
    pub radio:  radio::Token,
    /// The RTCC (SYSRTC0 on xG24), the low-power time base.
    pub rtcc:   rtcc::Token,
    /// USART0.
    pub usart0: Usart,
    /// The watchdog WDOG0.
    pub wdog:   WdogToken,
}

impl Peripherals {
    /// Acquire the singleton peripheral set once.
    ///
    /// On xG22 and xG24 this also opens the GPIO, HFXO, SYSCFG and MSC bus
    /// clocks (all gated at reset) so the returned tokens are usable.
    #[inline]
    pub fn take() -> Option<Self> {
        TAKEN.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).ok()?;
        for clock in BASE_BUS_CLOCKS {
            enable_bus(clock);
        }
        Some(Self {
            clocks: clock::Control::new(),
            flash:  flash::Flash::new(),
            gpio:   Gpio::new(),
            i2c0:   i2c::Token::new(),
            ldma:   Ldma::new(),
            radio:  radio::Token::new(),
            rtcc:   rtcc::Token::new(),
            usart0: Usart::new(Instance::Usart0),
            wdog:   WdogToken::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn singleton_and_tokens_are_zero_sized() {
        let first = Peripherals::take();
        assert!(first.is_some(), "the first take gets the peripherals");
        assert!(Peripherals::take().is_none(), "a second take gets nothing");
        assert_eq!(size_of::<clock::Control>(), 0);
        assert_eq!(size_of::<Gpio>(), 0);
        assert_eq!(size_of::<flash::Flash>(), 0);
        assert_eq!(size_of::<radio::Token>(), 0);
        assert_eq!(size_of::<i2c::Token>(), 0);
        assert_eq!(size_of::<rtcc::Token>(), 0);
        assert_eq!(size_of::<WdogToken>(), 0);
        assert_eq!(size_of::<Ldma>(), 0);
    }
}
