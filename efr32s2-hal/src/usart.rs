//! Asynchronous (UART) mode of the Series 2 USART: a polled transmitter
//! for logs and, with the `usart0-host` feature, the interrupt-driven
//! `host` link of network co-processor images.
//!
//! Register offsets are identical on xG21, xG22 and xG24; only the
//! peripheral base addresses and GPIO route offsets differ (see
//! [`crate::chip`]). xG24 has a single USART (USART0); its EUSARTs are a
//! different block and not supported here.

#[cfg(feature = "usart0-host")] pub mod host;

/// Whether the host link's transmitter is the interrupt-driven one
/// (feature `uart-tx-irq`, the A/B fallback of the LDMA transmitter), so that
/// an image can name the variant it is.
pub const HOST_TX_IRQ: bool = cfg!(feature = "uart-tx-irq");

use crate::{
    chip::{BusClock, base, route},
    clock::{self, HFXO_HZ},
    gpio::{Pin, PushPull},
};
use core::{fmt, ptr};

/// `USART_EN`: enables the block's registers.
const EN: Register = Register(0x04);
/// `USART_CTRL`: mode and oversampling.
const CTRL: Register = Register(0x08);
/// `USART_FRAME`: data bits, parity and stop bits.
const FRAME: Register = Register(0x0C);
/// `USART_CMD`: receiver and transmitter commands.
const CMD: Register = Register(0x14);
/// `USART_STATUS`: transmitter and receiver state.
const STATUS: Register = Register(0x18);
/// `USART_CLKDIV`: the fractional baud-rate divider.
const CLKDIV: Register = Register(0x1C);
/// `USART_TXDATA`: the next byte to send.
const TXDATA: Register = Register(0x3C);

/// `USART_CMD.RXDIS`: disable the receiver.
const CMD_RXDIS: u32 = 1 << 1;
/// `USART_CMD.TXEN`: enable the transmitter.
const CMD_TXEN: u32 = 1 << 2;
/// `USART_CMD.CLEARTX`: flush the transmit buffer.
const CMD_CLEARTX: u32 = 1 << 10;
/// `USART_CMD.CLEARRX`: flush the receive buffer.
const CMD_CLEARRX: u32 = 1 << 11;
/// `USART_STATUS.TXC`: transmission complete (shift register empty).
const STATUS_TXC: u32 = 1 << 5;
/// `USART_STATUS.TXBL`: the transmit buffer has room.
const STATUS_TXBL: u32 = 1 << 6;
/// 8 data bits, no parity, 1 stop bit.
const FRAME_8N1: u32 = 0x1005;

/// GPIO `USARTn_ROUTEEN`, the first of the instance's route registers.
const ROUTEEN: Route = Route(0);
/// GPIO `USARTn_ROUTEEN.TXPEN`: route the TX signal to its pin.
const ROUTEEN_TXPEN: u32 = 1 << 4;
/// GPIO `USARTn_TXROUTE`: port and pin of the TX signal.
const TXROUTE: Route = Route(0x18);

/// USART PCLK after [`crate::clock::Control::configure_hfxo`].
pub const PCLK_HZ: u32 = HFXO_HZ;

/// Which USART instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Instance {
    /// USART0, the only USART of the xG24.
    Usart0,
}

/// A register of the USART block, as its offset from the instance's base
/// (`USART_TypeDef`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Register(u32);

/// A GPIO route register of a USART instance, as its offset from the
/// instance's `USARTn_ROUTEEN` (`GPIO_USARTROUTE_TypeDef`, the same layout on
/// every die).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Route(u32);

/// Blocking UART transmitter.
pub struct UartTx {
    /// The TX pin, owned while it is routed to the USART.
    _tx:   Pin<PushPull>,
    /// The USART block.
    usart: Usart,
}

/// Exclusive ownership of one USART block.
pub struct Usart {
    /// Which block.
    instance: Instance,
}

impl Instance {
    /// Bus address of `register` of this instance.
    const fn address(self, register: Register) -> u32 { self.base().strict_add(register.0) }

    /// Base address of the block.
    const fn base(self) -> u32 {
        match self {
            Self::Usart0 => base::USART0,
        }
    }

    /// The block's bus-clock gate.
    const fn clock(self) -> BusClock {
        match self {
            Self::Usart0 => BusClock::USART0,
        }
    }

    /// Volatile read of `register`.
    fn read(self, register: Register) -> u32 {
        let address = ptr::with_exposed_provenance::<u32>(self.address(register).saturating_cast());
        // SAFETY: `address` is a register of this USART block: an aligned
        // word of always-mapped MMIO whose read touches no program memory.
        unsafe { address.read_volatile() }
    }

    /// Bus address of the route register `route` of this instance.
    const fn route_address(self, route: Route) -> u32 {
        let routeen = match self {
            Self::Usart0 => route::USART0_ROUTEEN,
        };
        base::GPIO.strict_add(routeen).strict_add(route.0)
    }

    /// Volatile read of the route register `route`.
    fn route_read(self, route: Route) -> u32 {
        let address = ptr::with_exposed_provenance::<u32>(self.route_address(route).saturating_cast());
        // SAFETY: `address` is a GPIO route register of this USART: an
        // aligned word of always-mapped MMIO whose read touches no program
        // memory.
        unsafe { address.read_volatile() }
    }

    /// Volatile write of `value` to the route register `route`.
    fn route_write(self, route: Route, value: u32) {
        let address = ptr::with_exposed_provenance_mut::<u32>(self.route_address(route).saturating_cast());
        // SAFETY: `address` is a GPIO route register of this USART; routing
        // its signals moves pins only and touches no program memory.
        unsafe { address.write_volatile(value) }
    }

    /// Volatile write of `value` to `register`.
    fn write(self, register: Register, value: u32) {
        let address = ptr::with_exposed_provenance_mut::<u32>(self.address(register).saturating_cast());
        // SAFETY: `address` is a register of this USART block; the USART
        // has no bus master of its own, so no value written to it touches
        // program memory.
        unsafe { address.write_volatile(value) }
    }
}

impl UartTx {
    /// Wait until the shift register is empty.
    #[inline]
    pub fn flush(&mut self) {
        let instance = self.usart.instance;
        while instance.read(STATUS) & STATUS_TXC == 0 {}
    }

    /// Send one byte, waiting for room in the transmit buffer.
    #[inline]
    pub fn write_byte(&mut self, byte: u8) {
        let instance = self.usart.instance;
        while instance.read(STATUS) & STATUS_TXBL == 0 {}
        instance.write(TXDATA, u32::from(byte));
    }

    /// Send `bytes` in order ([`UartTx::write_byte`] for each).
    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_byte(byte);
        }
    }
}

impl Usart {
    /// The block this token owns.
    #[inline]
    #[must_use = "the instance is only read"]
    pub const fn instance(&self) -> Instance { self.instance }

    /// Configure a TX-only 8N1 UART on `tx`.
    #[inline]
    #[must_use = "the transmitter owns the USART and its pin"]
    pub fn into_uart_tx(self, tx: Pin<PushPull>, baud: u32) -> UartTx {
        let instance = self.instance;
        clock::enable_bus(instance.clock());
        instance.write(EN, 1);
        instance.write(CMD, CMD_RXDIS | CMD_CLEARTX | CMD_CLEARRX);
        // Asynchronous mode, 16x oversampling.
        instance.write(CTRL, 0);
        instance.write(FRAME, FRAME_8N1);
        instance.write(CLKDIV, clkdiv(PCLK_HZ, baud));
        instance.route_write(TXROUTE, route_value(&tx));
        instance.route_write(ROUTEEN, instance.route_read(ROUTEEN) | ROUTEEN_TXPEN);
        instance.write(CMD, CMD_TXEN);
        UartTx { usart: self, _tx: tx }
    }

    /// The token of `instance`, handed out once by
    /// [`crate::peripherals::Peripherals::take`].
    pub(crate) const fn new(instance: Instance) -> Self { Self { instance } }
}

impl fmt::Write for UartTx {
    #[inline]
    fn write_char(&mut self, c: char) -> fmt::Result { self.write_str(c.encode_utf8(&mut [0; 4])) }

    #[inline]
    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> fmt::Result { fmt::write(self, args) }

    /// Sends `s` with every `\n` as `\r\n`.
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
        Ok(())
    }
}

/// Route register value: `PORT` in bits 1:0, `PIN` in bits 19:16.
pub(crate) const fn route_value<M>(pin: &Pin<M>) -> u32 { pin.port().index() | (u32::from(pin.number()) << 16_u32) }

/// Register value of `CLKDIV` for 16x oversampling.
///
/// Computed exactly like GSDK `USART_BaudrateAsyncSet`:
/// `(round(32 * fclk / (16 * baud)) - 32) * 8`. The resulting baud rate is
/// `fclk / (16 * (1 + CLKDIV / 256))`.
///
/// # Panics
///
/// If `baud` is 0.
#[inline]
#[must_use = "the divider is only computed"]
pub const fn clkdiv(fclk: u32, baud: u32) -> u32 {
    let ovs_baud = u64::from(baud).strict_mul(16);
    let div = u64::from(fclk).strict_mul(32).strict_add(ovs_baud.div_euclid(2)).div_euclid(ovs_baud);
    let clkdiv: u32 = div.saturating_sub(32).wrapping_mul(8).truncate();
    clkdiv & 0x007F_FFF8
}

#[cfg(test)]
mod tests {
    use super::clkdiv;
    #[cfg(feature = "efr32mg24")]
    use super::{Instance, ROUTEEN, TXROUTE};

    #[test]
    fn clkdiv_matches_gsdk_for_115200() {
        // round(32 * 38.4e6 / (16 * 115200)) = 667 -> (667 - 32) * 8.
        assert_eq!(clkdiv(38_400_000, 115_200), 5080);
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn xg24_route_addresses() {
        // GSDK 4.5.0 efr32mg24a410f1536im48.h / efr32mg24_gpio.h.
        assert_eq!(Instance::Usart0.base(), 0x4005_C000);
        assert_eq!(Instance::Usart0.route_address(ROUTEEN), 0x4003_C720);
        assert_eq!(Instance::Usart0.route_address(TXROUTE), 0x4003_C738);
    }

    #[test]
    #[cfg(feature = "hfxo-39mhz")]
    fn clkdiv_at_39mhz() {
        // round(32 * 39e6 / (16 * 460800)) = 169 -> (169 - 32) * 8.
        assert_eq!(clkdiv(39_000_000, 460_800), 1096);
        assert_eq!(clkdiv(39_000_000, 115_200), 5160);
        assert_eq!(clkdiv(39_000_000, 921_600), 424);
    }
}
