//! Typed EFR32 Series 2 GPIO primitives (identical on xG21 and xG22; on xG24
//! the port registers start 0x30 later, everything else is unchanged).
//!
//! The register layout is the Series-2 layout at `0x4003_C000`; it is not
//! compatible with the Series-1 GPIO block at `0x4000_A000`.

use crate::{chip::base, mmio::Register};
use core::marker::PhantomData;

/// xG24: the port registers start 0x30 after the GPIO base.
#[cfg(feature = "efr32mg24")]
const PORT_OFFSET: u32 = 0x30;
/// Distance between two ports' register groups.
const PORT_STRIDE: u32 = 0x30;
/// `P[n].MODEL`: the modes of pins 0..=7, relative to the port.
const MODEL_OFFSET: u32 = 0x04;
/// `P[n].MODEH`: the modes of pins 8..=15, relative to the port.
const MODEH_OFFSET: u32 = 0x0C;
/// `P[n].DOUT`: the output latches, relative to the port.
const DOUT_OFFSET: u32 = 0x10;
/// `P[n].DIN`: the input levels, relative to the port.
const DIN_OFFSET: u32 = 0x14;

/// `GPIO_LOCK`: writing [`GPIO_LOCK_UNLOCK`] opens the configuration.
const GPIO_LOCK: Register = Register::new(base::GPIO + 0x300);
/// `GPIO_EXTIPSELL`: the port of EXTI channels 0..=7.
const EXTIPSELL: Register = Register::new(base::GPIO + 0x400);
/// `GPIO_EXTIPINSELL`: the pin of EXTI channels 0..=7 within its group.
const EXTIPINSELL: Register = Register::new(base::GPIO + 0x408);
/// `GPIO_EXTIRISE`: rising-edge triggers.
const EXTIRISE: Register = Register::new(base::GPIO + 0x410);
/// `GPIO_EXTIFALL`: falling-edge triggers.
const EXTIFALL: Register = Register::new(base::GPIO + 0x414);
/// `GPIO_IF`: the EXTI flags.
const GPIO_IF: Register = Register::new(base::GPIO + 0x420);
/// `GPIO_IEN`: the EXTI interrupt enables.
const GPIO_IEN: Register = Register::new(base::GPIO + 0x424);

/// `GPIO_LOCK.LOCKKEY` unlock code.
const GPIO_LOCK_UNLOCK: u32 = 0xA534;

/// `MODEn` disabled (reset).
const MODE_DISABLED: u32 = 0;
/// `MODEn` `INPUT`.
const MODE_INPUT: u32 = 1;
/// `MODEn` `INPUTPULL`.
const MODE_INPUT_PULL: u32 = 2;
/// `MODEn` `PUSHPULL`.
const MODE_PUSH_PULL: u32 = 4;
/// `MODEn` `WIREDANDPULLUPFILTER`.
const MODE_WIRED_AND_PULLUP_FILTER: u32 = 11;
/// One `MODEn` field.
const MODE_MASK: u32 = 0xF;
/// One `EXTIPSELn` or `EXTIPINSELn` field.
const EXTI_SELECT_MASK: u32 = 0x3;
/// Pins per port.
const PINS: u8 = 16;
/// Pins per `MODEL`/`MODEH` register, and EXTI channels.
const PINS_PER_MODE_REGISTER: u8 = 8;

/// GPIO port indices implemented by EFR32MG21 / EFR32MG22.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
#[expect(
    clippy::min_ident_chars,
    reason = "the GSDK port names; kufuchs1/pmg24_rust (board crate) names them (`Port::C`)"
)]
pub enum Port {
    /// Port A.
    A = 0,
    /// Port B.
    B = 1,
    /// Port C.
    C = 2,
    /// Port D.
    D = 3,
}

/// An output level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Level {
    /// Driven or pulled high.
    High,
    /// Driven or pulled low.
    Low,
}

/// The bias of an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Pull {
    /// The internal pull-down.
    Down,
    /// Plain input. The board must provide any required external bias.
    None,
    /// The internal pull-up.
    Up,
}

/// The edges that raise an EXTI interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InterruptEdge {
    /// Both edges.
    Both,
    /// Falling edges.
    Falling,
    /// Rising edges.
    Rising,
}

/// Why a pin or interrupt line could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The pin has no same-numbered EXTI channel (pins 8..=15).
    InterruptLineUnavailable,
    /// The port has no such pin (16 and up).
    InvalidPin,
}

/// Mode marker: disabled (reset, high impedance).
#[non_exhaustive]
pub struct Disabled;
/// Mode marker: input.
#[non_exhaustive]
pub struct Input;
/// Mode marker: push-pull output.
#[non_exhaustive]
pub struct PushPull;
/// Open-drain output with the internal pull-up and glitch filter (I2C).
#[non_exhaustive]
pub struct OpenDrain;

/// Ownership token for the GPIO block.
pub struct Gpio {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

/// Uniquely owned GPIO pin in a type-level mode.
pub struct Pin<MODE> {
    /// The mode marker.
    _mode:  PhantomData<MODE>,
    /// The pin number within the port, `0..16`.
    number: u8,
    /// The port.
    port:   Port,
}

impl Port {
    /// The port's index (`0` for port A), as `EXTIPSEL` and the route
    /// registers take it.
    pub(crate) const fn index(self) -> u32 {
        match self {
            Self::A => 0,
            Self::B => 1,
            Self::C => 2,
            Self::D => 3,
        }
    }
}

impl Gpio {
    /// Claim one physical pin.
    ///
    /// # Safety
    ///
    /// The caller must ensure that no other live [`Pin`] names the same
    /// `(port, number)`. Board resource singletons are the intended caller.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPin`] for a pin number of 16 or more.
    #[inline]
    pub const unsafe fn claim_pin(&mut self, port: Port, number: u8) -> Result<Pin<Disabled>, Error> {
        // SAFETY: the caller guarantees unique ownership, the contract of
        // `steal`.
        unsafe { Pin::steal(port, number) }
    }

    /// The token, handed out once by
    /// [`crate::peripherals::Peripherals::take`].
    pub(crate) const fn new() -> Self { Self { _private: () } }
}

impl<MODE> Pin<MODE> {
    /// Write `mode` to the pin's `MODEn` field.
    fn configure_mode(&self, mode: u32) {
        let (register, shift) = self.mode_register();
        GPIO_LOCK.write(GPIO_LOCK_UNLOCK);
        register.modify(MODE_MASK.strict_shl(shift), mode.strict_shl(shift));
    }

    /// Return the pin to the reset (disabled, high-impedance) mode.
    #[inline]
    #[must_use = "the pin is only reconfigured into the returned one"]
    pub fn into_disabled(self) -> Pin<Disabled> {
        self.configure_mode(MODE_DISABLED);
        self.set_latch(Level::Low);
        Pin { _mode: PhantomData, number: self.number, port: self.port }
    }

    /// The pin's bit in the port's `DIN`/`DOUT` and in the EXTI registers.
    const fn mask(&self) -> u32 { 1_u32.strict_shl(self.number.widen()) }

    /// The `MODEL`/`MODEH` register of the pin and the shift of its field.
    const fn mode_register(&self) -> (Register, u32) {
        if self.number < PINS_PER_MODE_REGISTER {
            (Register::new(self.port_base().strict_add(MODEL_OFFSET)), u32::from(self.number).strict_mul(4))
        } else {
            let field = self.number.strict_sub(PINS_PER_MODE_REGISTER);
            (Register::new(self.port_base().strict_add(MODEH_OFFSET)), u32::from(field).strict_mul(4))
        }
    }

    /// The pin number within its port.
    #[inline]
    #[must_use = "the pin number is only read"]
    pub const fn number(&self) -> u8 { self.number }

    /// The pin's port.
    #[inline]
    #[must_use = "the port is only read"]
    pub const fn port(&self) -> Port { self.port }

    /// The bus address of the port's register group.
    const fn port_base(&self) -> u32 {
        base::GPIO.strict_add(PORT_OFFSET).strict_add(self.port.index().strict_mul(PORT_STRIDE))
    }

    /// Input level (valid in every enabled input/open-drain mode).
    #[inline]
    #[must_use = "the level is only read"]
    pub fn read_input(&self) -> bool {
        Register::new(self.port_base().strict_add(DIN_OFFSET)).read() & self.mask() != 0
    }

    /// Set (`High`) or clear (`Low`) the pin's output latch.
    fn set_latch(&self, level: Level) {
        let dout = Register::new(self.port_base().strict_add(DOUT_OFFSET));
        let alias = match level {
            Level::Low => dout.clear(),
            Level::High => dout.set(),
        };
        alias.write(self.mask());
    }
}

impl Pin<Disabled> {
    /// Input with `pull`.
    #[inline]
    #[must_use = "the pin is only reconfigured into the returned one"]
    pub fn into_input(self, pull: Pull) -> Pin<Input> {
        let (mode, latch) = match pull {
            Pull::None => (MODE_INPUT, Level::Low),
            Pull::Up => (MODE_INPUT_PULL, Level::High),
            Pull::Down => (MODE_INPUT_PULL, Level::Low),
        };
        self.set_latch(latch);
        self.configure_mode(mode);
        Pin { _mode: PhantomData, number: self.number, port: self.port }
    }

    /// Open-drain (`WIREDANDPULLUPFILTER`) with the latch released, the
    /// mode GSDK `I2CSPM_Init` uses for SCL/SDA.
    #[inline]
    #[must_use = "the pin is only reconfigured into the returned one"]
    pub fn into_open_drain(self) -> Pin<OpenDrain> {
        self.set_latch(Level::High);
        self.configure_mode(MODE_WIRED_AND_PULLUP_FILTER);
        Pin { _mode: PhantomData, number: self.number, port: self.port }
    }

    /// Push-pull output, driving `initial` first.
    #[inline]
    #[must_use = "the pin is only reconfigured into the returned one"]
    pub fn into_push_pull(self, initial: Level) -> Pin<PushPull> {
        self.set_latch(initial);
        self.configure_mode(MODE_PUSH_PULL);
        Pin { _mode: PhantomData, number: self.number, port: self.port }
    }

    /// Construct a pin without consulting the GPIO ownership token.
    ///
    /// # Safety
    ///
    /// The caller must guarantee unique ownership. This exists for board
    /// singleton construction and terminal fault indication only.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPin`] for a pin number of 16 or more.
    #[inline]
    pub const unsafe fn steal(port: Port, number: u8) -> Result<Self, Error> {
        if number >= PINS {
            return Err(Error::InvalidPin);
        }
        Ok(Self { _mode: PhantomData, number, port })
    }
}

impl Pin<OpenDrain> {
    /// Release the line (pulled high) or drive it low.
    #[inline]
    pub fn set_released(&mut self, released: bool) { self.set_latch(if released { Level::High } else { Level::Low }); }
}

impl Pin<PushPull> {
    /// Whether the output latch is high.
    #[inline]
    #[must_use = "the latch is only read"]
    pub fn is_set_high(&self) -> bool {
        Register::new(self.port_base().strict_add(DOUT_OFFSET)).read() & self.mask() != 0
    }

    /// Drive the pin high.
    #[inline]
    pub fn set_high(&mut self) { self.set_latch(Level::High); }

    /// Drive the pin low.
    #[inline]
    pub fn set_low(&mut self) { self.set_latch(Level::Low); }

    /// Invert the output.
    #[inline]
    pub fn toggle(&mut self) {
        if self.is_set_high() {
            self.set_low();
        } else {
            self.set_high();
        }
    }
}

impl Pin<Input> {
    /// Clear this pin's EXTI flag.
    #[inline]
    pub fn clear_interrupt(&mut self) { clear_line(self.number); }

    /// Route this pin to its same-numbered Series-2 EXTI channel.
    ///
    /// Series 2 exposes eight regular EXTI channels. Channel `n` selects one
    /// of pins `n`, `n + 4`, `n + 8`, or `n + 12`; therefore this helper is
    /// deliberately limited to pins 0 through 7.
    ///
    /// # Errors
    ///
    /// [`Error::InterruptLineUnavailable`] for pins 8 through 15.
    #[inline]
    pub fn configure_interrupt(&mut self, edge: InterruptEdge) -> Result<(), Error> {
        if self.number >= PINS_PER_MODE_REGISTER {
            return Err(Error::InterruptLineUnavailable);
        }

        let line = self.number;
        let mask = self.mask();
        let shift = u32::from(line).strict_mul(4);
        let rising = matches!(edge, InterruptEdge::Rising | InterruptEdge::Both);
        let falling = matches!(edge, InterruptEdge::Falling | InterruptEdge::Both);
        GPIO_LOCK.write(GPIO_LOCK_UNLOCK);
        GPIO_IEN.clear().write(mask);
        EXTIPSELL.modify(EXTI_SELECT_MASK.strict_shl(shift), self.port.index().strict_shl(shift));
        EXTIPINSELL.modify(EXTI_SELECT_MASK.strict_shl(shift), u32::from(line.rem_euclid(4)).strict_shl(shift));
        EXTIRISE.modify(mask, if rising { mask } else { 0 });
        EXTIFALL.modify(mask, if falling { mask } else { 0 });
        clear_line(line);
        GPIO_IEN.set().write(mask);
        Ok(())
    }

    /// Disable this pin's EXTI interrupt and clear its flag.
    #[inline]
    pub fn disable_interrupt(&mut self) {
        GPIO_IEN.clear().write(self.mask());
        clear_line(self.number);
    }

    /// Whether this pin's EXTI flag is set.
    #[inline]
    #[must_use = "the flag is only read"]
    pub fn interrupt_pending(&self) -> bool { interrupt_line_pending(self.number) }

    /// Input level.
    #[inline]
    #[must_use = "the level is only read"]
    pub fn is_high(&self) -> bool { self.read_input() }
}

/// Read one EXTI flag without constructing a pin alias.
#[inline]
#[must_use = "the flag is only read"]
pub fn interrupt_line_pending(line: u8) -> bool { line < PINS && GPIO_IF.read() & 1_u32.strict_shl(line.widen()) != 0 }

/// Clear one EXTI flag without constructing a pin alias.
///
/// # Safety
///
/// The caller must own the interrupt line or be its interrupt handler.
#[inline]
pub unsafe fn clear_interrupt_line(line: u8) { clear_line(line); }

/// Clear EXTI flag `line` (ignored from 16 up).
fn clear_line(line: u8) {
    if line < PINS {
        GPIO_IF.clear().write(1_u32.strict_shl(line.widen()));
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "efr32mg24")]
    use super::{DOUT_OFFSET, Disabled, Pin, Port};
    use super::{EXTIPINSELL, EXTIPSELL, GPIO_IEN, GPIO_IF};
    #[cfg(feature = "efr32mg24")]
    use core::marker::PhantomData;

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn xg24_port_registers_start_at_0x30() {
        // efr32mg24_gpio.h: P[0].MODEL 0x34, P[1].MODEL 0x64, P[0].DOUT 0x40.
        let usart_tx = Pin::<Disabled> { _mode: PhantomData, number: 5, port: Port::A };
        let (tx_register, tx_shift) = usart_tx.mode_register();
        assert_eq!((tx_register.address(), tx_shift), (0x4003_C034, 20), "PA5 is in P[0].MODEL");
        assert_eq!(usart_tx.port_base().strict_add(DOUT_OFFSET), 0x4003_C040, "P[0].DOUT");
        let pb0 = Pin::<Disabled> { _mode: PhantomData, number: 0, port: Port::B };
        let (pb0_model, pb0_shift) = pb0.mode_register();
        assert_eq!((pb0_model.address(), pb0_shift), (0x4003_C064, 0), "PB0 is in P[1].MODEL");
    }

    #[test]
    fn interrupt_registers_are_series_two_aliases() {
        assert_eq!(EXTIPSELL.address(), 0x4003_C400, "EXTIPSELL");
        assert_eq!(EXTIPINSELL.address(), 0x4003_C408, "EXTIPINSELL");
        assert_eq!(GPIO_IF.clear().address(), 0x4003_E420, "IF clear alias");
        assert_eq!(GPIO_IEN.set().address(), 0x4003_D424, "IEN set alias");
    }
}
