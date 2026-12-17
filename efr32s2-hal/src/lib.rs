//! Pure-Rust peripheral support for EFR32 Series 2 (EFR32MG24).
//!
//! Exactly one chip feature must be enabled: `efr32mg24`, through its PA
//! variant (`efr32mg24-pa10` or `efr32mg24-pa20`). The crate keeps the
//! Series 2 family structure: die-specific items are gated on the chip
//! feature, so another xG2x die is added as a further feature
//! (docs/PORTING.md).
//! Register addresses and field layouts are checked against the GSDK 4.5.0
//! device headers; see `docs/book/src/platform-guides/efr32.md`.

#![no_std]
// Const trait implementations of the standard library, so that const
// functions use `?`, `From` and slice ranges like the rest of the code: the
// radio's calibration slots, the receive ring and the host link's ring are
// const functions. `widen`/`truncate` (`integer_widen_truncate`) for the
// conversions that cannot lose bits or keep the low bits on purpose,
// `saturating_cast` (`integer_casts`) for register addresses taken as
// pointers.
#![feature(const_convert, const_index, const_trait_impl, const_try, integer_casts, integer_widen_truncate)]
// The ACK-in-ISR receive path reads its frame fields and takes its ACK start
// in const functions, with the methods of Option and bool and `Ord`.
#![cfg_attr(feature = "isr-ack", feature(const_bool, const_cmp, const_option_ops))]

#[cfg(not(feature = "efr32mg24"))]
compile_error!("efr32s2-hal: enable one chip feature (`efr32mg24`)");
#[cfg(all(feature = "efr32mg24", not(any(feature = "efr32mg24-pa10", feature = "efr32mg24-pa20"))))]
compile_error!("efr32s2-hal: EFR32MG24 needs its PA variant (`efr32mg24-pa10` or `efr32mg24-pa20`)");
#[cfg(all(feature = "efr32mg24-pa10", feature = "efr32mg24-pa20"))]
compile_error!("efr32s2-hal: enable only one of `efr32mg24-pa10` / `efr32mg24-pa20`");
#[cfg(all(feature = "hfxo-39mhz", not(feature = "efr32mg24")))]
compile_error!("efr32s2-hal: `hfxo-39mhz` is only supported on EFR32MG24");
#[cfg(all(feature = "hfxo-38m4hz", not(feature = "efr32mg24")))]
compile_error!("efr32s2-hal: `hfxo-38m4hz` selects the xG24 38.4 MHz radio PHY (EFR32MG24 only)");
#[cfg(all(feature = "hfxo-38m4hz", feature = "hfxo-39mhz"))]
compile_error!("efr32s2-hal: enable only one of `hfxo-38m4hz` / `hfxo-39mhz`");
#[cfg(all(feature = "link-model", target_os = "none"))]
compile_error!("efr32s2-hal: `link-model` is the host link's model for host tests, not for an image");
#[cfg(all(feature = "usart0-host", not(feature = "rt"), target_os = "none"))]
compile_error!("efr32s2-hal: `usart0-host` firmware needs the `rt` feature");

#[cfg(feature = "efr32mg24")] pub mod buram;
pub mod chip;
pub mod clock;
pub mod delay;
pub mod devinfo;
pub mod flash;
pub mod gecko_bootloader;
#[cfg(feature = "efr32mg24")] pub mod gpcrc;
pub mod gpio;
pub mod i2c;
pub mod ldma;
mod mmio;
pub mod mpu;
pub mod peripherals;
pub mod power;
pub mod radio;
#[cfg(feature = "efr32mg24")] pub mod radioaes;
pub mod reset;
pub mod rtcc;
#[cfg(feature = "efr32mg24")] pub mod se;
#[cfg(feature = "time-driver")]
pub mod time_driver;
pub mod usart;
pub mod vectors;
mod waker;
pub mod watchdog;
