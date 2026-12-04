//! Polled I2C0 controller (`embedded-hal` 1.0 [`I2c`](embedded_hal::i2c::I2c)).
//!
//! Register layout is identical on xG21 and xG22 (GSDK `efr32mg2x_i2c.h`);
//! only the GPIO route offset differs. The transfer sequence follows GSDK
//! `I2C_Transfer`: START + address, ACK/NACK per byte, repeated START on a
//! direction change, STOP after the last operation. Every wait is bounded.

use crate::{
    chip::{BusClock, base, route},
    clock::{self, HFXO_HZ},
    delay::Deadline,
    gpio::{OpenDrain, Pin},
    mmio::Register,
    usart,
};
use embedded_hal::i2c::{self as bus, ErrorKind, ErrorType, NoAcknowledgeSource, Operation, SevenBitAddress};

/// `I2C_EN`.
const EN: Register = Register::new(base::I2C0 + 0x04);
/// `I2C_CTRL`.
const CTRL: Register = Register::new(base::I2C0 + 0x08);
/// `I2C_CMD`.
const CMD: Register = Register::new(base::I2C0 + 0x0C);
/// `I2C_STATE`.
const STATE: Register = Register::new(base::I2C0 + 0x10);
/// `I2C_CLKDIV`.
const CLKDIV: Register = Register::new(base::I2C0 + 0x18);
/// `I2C_RXDATA`.
const RXDATA: Register = Register::new(base::I2C0 + 0x24);
/// `I2C_TXDATA`.
const TXDATA: Register = Register::new(base::I2C0 + 0x34);
/// `I2C_IF`: the interrupt flags.
const IF: Register = Register::new(base::I2C0 + 0x3C);

/// `GPIO_I2C0_ROUTEEN`.
const ROUTEEN: Register = Register::new(base::GPIO + route::I2C0_ROUTEEN);
/// `GPIO_I2C0_SCLROUTE`.
const SCLROUTE: Register = Register::new(base::GPIO + route::I2C0_ROUTEEN + 0x04);
/// `GPIO_I2C0_SDAROUTE`.
const SDAROUTE: Register = Register::new(base::GPIO + route::I2C0_ROUTEEN + 0x08);
/// `ROUTEEN.SCLPEN`.
const ROUTEEN_SCLPEN: u32 = 1 << 0;
/// `ROUTEEN.SDAPEN`.
const ROUTEEN_SDAPEN: u32 = 1 << 1;

/// `EN.EN`.
const EN_EN: u32 = 1;
/// `CTRL` at reset: controller, no automatic ACK or STOP.
const CTRL_DEFAULT: u32 = 0;
/// `CMD.START`.
const CMD_START: u32 = 1 << 0;
/// `CMD.STOP`.
const CMD_STOP: u32 = 1 << 1;
/// `CMD.ACK`.
const CMD_ACK: u32 = 1 << 2;
/// `CMD.NACK`.
const CMD_NACK: u32 = 1 << 3;
/// `CMD.ABORT`.
const CMD_ABORT: u32 = 1 << 5;
/// `CMD.CLEARTX`.
const CMD_CLEARTX: u32 = 1 << 6;
/// `CMD.CLEARPC`.
const CMD_CLEARPC: u32 = 1 << 7;
/// `STATE.BUSY`.
const STATE_BUSY: u32 = 1 << 0;

/// `IF.RXDATAV`: a received byte is waiting.
const IF_RXDATAV: u32 = 1 << 5;
/// `IF.ACK`.
const IF_ACK: u32 = 1 << 6;
/// `IF.NACK`.
const IF_NACK: u32 = 1 << 7;
/// `IF.MSTOP`: the STOP condition was sent.
const IF_MSTOP: u32 = 1 << 8;
/// `IF.ARBLOST`.
const IF_ARBLOST: u32 = 1 << 9;
/// `IF.BUSERR`.
const IF_BUSERR: u32 = 1 << 10;
/// The flags that end a transfer with an error.
const IF_ERRORS: u32 = IF_ARBLOST | IF_BUSERR;

/// I2C0 runs from LSPCLK = PCLK / 2 on both dies.
pub const LSPCLK_HZ: u32 = HFXO_HZ.div_euclid(2);
/// Per-byte timeout (100 kHz byte = 90 us; allow clock stretching).
const BYTE_TIMEOUT_US: u32 = 5_000;

/// Why a transfer failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Another controller won the bus.
    ArbitrationLost,
    /// A misplaced START or STOP condition.
    Bus,
    /// The address or a data byte was not acknowledged.
    Nack(NoAcknowledgeSource),
    /// A byte did not finish within the per-byte timeout.
    Timeout,
}

/// Exclusive ownership of I2C0.
pub struct Token {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

/// Polled I2C0 master.
pub struct I2c {
    /// The SCL pin, routed to I2C0.
    _scl:   Pin<OpenDrain>,
    /// The SDA pin, routed to I2C0.
    _sda:   Pin<OpenDrain>,
    /// The ownership token.
    _token: Token,
}

impl bus::Error for Error {
    #[inline]
    fn kind(&self) -> ErrorKind {
        match *self {
            Self::Nack(source) => ErrorKind::NoAcknowledge(source),
            Self::ArbitrationLost => ErrorKind::ArbitrationLoss,
            Self::Bus => ErrorKind::Bus,
            Self::Timeout => ErrorKind::Other,
        }
    }
}

impl Token {
    /// Route I2C0 to `scl`/`sda` and run at `frequency_hz` (standard-mode
    /// 4:4 duty, at most 400 kHz).
    #[inline]
    #[must_use = "dropping the controller releases the pins and the token"]
    pub fn into_master(self, scl: Pin<OpenDrain>, sda: Pin<OpenDrain>, frequency_hz: u32) -> I2c {
        clock::enable_bus(BusClock::I2C0);
        SCLROUTE.write(usart::route_value(&scl));
        SDAROUTE.write(usart::route_value(&sda));
        ROUTEEN.write(ROUTEEN.read() | ROUTEEN_SCLPEN | ROUTEEN_SDAPEN);
        EN.write(EN_EN);
        CTRL.write(CTRL_DEFAULT);
        CLKDIV.write(clkdiv(LSPCLK_HZ, frequency_hz));
        if STATE.read() & STATE_BUSY != 0 {
            CMD.write(CMD_ABORT);
        }
        I2c { _scl: scl, _sda: sda, _token: self }
    }

    /// The token, handed out once by
    /// [`crate::peripherals::Peripherals::take`].
    pub(crate) const fn new() -> Self { Self { _private: () } }
}

impl I2c {
    /// Clear the flags in `mask`.
    fn clear_flags(mask: u32) { IF.clear().write(mask); }

    /// Read `buffer`, acknowledging every byte but the last. The last byte
    /// always gets a NACK: either `STOP` or a repeated `START` follows.
    fn read_bytes(buffer: &mut [u8]) -> Result<(), Error> {
        let len = buffer.len();
        for (index, slot) in buffer.iter_mut().enumerate() {
            Self::wait_flags(IF_RXDATAV)?;
            *slot = RXDATA.read().truncate();
            Self::clear_flags(IF_RXDATAV);
            let command = if index.strict_add(1) == len { CMD_NACK } else { CMD_ACK };
            CMD.write(command);
        }
        Ok(())
    }

    /// Abort the transfer and drop the buffered data and flags.
    fn recover() {
        CMD.write(CMD_ABORT | CMD_CLEARTX | CMD_CLEARPC);
        Self::clear_flags(u32::MAX);
    }

    /// Run `operations` on `address`, with a (repeated) `START` before
    /// every change of direction; no `STOP`.
    fn run(address: u8, operations: &mut [Operation<'_>]) -> Result<(), Error> {
        let mut previous_read: Option<bool> = None;
        for operation in operations.iter_mut() {
            let is_read = matches!(*operation, Operation::Read(_));
            if previous_read != Some(is_read) {
                Self::start(address, is_read)?;
                previous_read = Some(is_read);
            }
            match *operation {
                Operation::Write(bytes) => Self::write_bytes(bytes)?,
                Operation::Read(ref mut buffer) => Self::read_bytes(buffer)?,
            }
        }
        Ok(())
    }

    /// Send `START` and the address byte; `read_mode` sets the R/W bit.
    fn start(address: u8, read_mode: bool) -> Result<(), Error> {
        Self::clear_flags(IF_ACK | IF_NACK);
        CMD.write(CMD_START);
        TXDATA.write((u32::from(address) << 1_u32) | u32::from(read_mode));
        let flags = Self::wait_flags(IF_ACK | IF_NACK)?;
        Self::clear_flags(IF_ACK | IF_NACK);
        if flags & IF_NACK != 0 {
            return Err(Error::Nack(NoAcknowledgeSource::Address));
        }
        Ok(())
    }

    /// Send `STOP` and wait until it is on the bus.
    fn stop() -> Result<(), Error> {
        Self::clear_flags(IF_MSTOP);
        CMD.write(CMD_STOP);
        Self::wait_flags(IF_MSTOP).map(|_flags| ())
    }

    /// Wait for one of the flags in `mask`; the flags read then.
    fn wait_flags(mask: u32) -> Result<u32, Error> {
        let deadline = Deadline::after_us(BYTE_TIMEOUT_US);
        loop {
            let flags = IF.read();
            if flags & IF_ERRORS != 0 {
                return Err(if flags & IF_ARBLOST != 0 { Error::ArbitrationLost } else { Error::Bus });
            }
            if flags & mask != 0 {
                return Ok(flags);
            }
            if deadline.expired() {
                return Err(Error::Timeout);
            }
        }
    }

    /// Send `bytes`, each of which must be acknowledged.
    fn write_bytes(bytes: &[u8]) -> Result<(), Error> {
        for &byte in bytes {
            TXDATA.write(u32::from(byte));
            let flags = Self::wait_flags(IF_ACK | IF_NACK)?;
            Self::clear_flags(IF_ACK | IF_NACK);
            if flags & IF_NACK != 0 {
                return Err(Error::Nack(NoAcknowledgeSource::Data));
            }
        }
        Ok(())
    }
}

impl ErrorType for I2c {
    type Error = Error;
}

impl bus::I2c<SevenBitAddress> for I2c {
    #[inline]
    fn read(&mut self, address: u8, read: &mut [u8]) -> Result<(), Self::Error> {
        self.transaction(address, &mut [Operation::Read(read)])
    }

    #[inline]
    fn transaction(&mut self, address: u8, operations: &mut [Operation<'_>]) -> Result<(), Self::Error> {
        CMD.write(CMD_CLEARTX | CMD_CLEARPC);
        Self::clear_flags(u32::MAX);
        match Self::run(address, operations) {
            Ok(()) => Self::stop(),
            Err(error) => {
                // Release the bus even after a NACK so the next transfer
                // starts from idle; the transfer's error is the one reported.
                let _released = Self::stop();
                Self::recover();
                Err(error)
            },
        }
    }

    #[inline]
    fn write(&mut self, address: u8, write: &[u8]) -> Result<(), Self::Error> {
        self.transaction(address, &mut [Operation::Write(write)])
    }

    #[inline]
    fn write_read(&mut self, address: u8, write: &[u8], read: &mut [u8]) -> Result<(), Self::Error> {
        self.transaction(address, &mut [Operation::Write(write), Operation::Read(read)])
    }
}

/// GSDK `I2C_BusFreqSet` for `i2cClockHLRStandard` (Nlow = Nhigh = 4):
/// `DIV = (fref - 8 * fscl) / (8 * fscl) - 1`, rounded up so the bus is never
/// faster than requested.
#[inline]
#[must_use = "the divider is only computed"]
pub const fn clkdiv(fref: u32, fscl: u32) -> u32 {
    let period = fscl.strict_mul(8);
    let div = fref.saturating_sub(period).div_ceil(period);
    div.saturating_sub(1) & 0x1FF
}

#[cfg(test)]
mod tests {
    use super::clkdiv;

    #[test]
    fn standard_mode_divider() {
        // 19.2 MHz / (8 * (22 + 1) + 8) = 100 kHz exactly.
        assert_eq!(clkdiv(19_200_000, 100_000), 22, "100 kHz");
        // 400 kHz: (19.2e6 - 3.2e6) / 3.2e6 = 5 -> DIV 4 (400 kHz).
        assert_eq!(clkdiv(19_200_000, 400_000), 4, "400 kHz");
    }
}
