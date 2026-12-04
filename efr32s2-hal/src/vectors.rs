//! Interrupt vector table (`__INTERRUPTS`) and `Interrupt` numbers.
//!
//! Generated from the GSDK 4.5.0 device headers (`IRQn_Type`). Enable the
//! `rt` feature: the build script then puts the matching `link/<chip>/device.x`
//! on the linker's search path for cortex-m-rt's `link.x`. Handlers are
//! overridden by defining an `extern "C"` function with the vector name.

use cortex_m::interrupt::InterruptNumber;

/// Number of external interrupts on EFR32MG24 (IRQ 15 and 64 are reserved).
#[cfg(feature = "efr32mg24")]
pub const IRQ_COUNT: usize = 76;

/// External interrupt numbers (GSDK `IRQn_Type`).
#[cfg(feature = "efr32mg24")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
#[non_exhaustive]
#[expect(non_camel_case_types, reason = "the GSDK `IRQn_Type` names, which are the handlers' symbol names too")]
pub enum Interrupt {
    SMU_SECURE        = 0,
    SMU_S_PRIVILEGED  = 1,
    SMU_NS_PRIVILEGED = 2,
    EMU               = 3,
    TIMER0            = 4,
    TIMER1            = 5,
    TIMER2            = 6,
    TIMER3            = 7,
    TIMER4            = 8,
    USART0_RX         = 9,
    USART0_TX         = 10,
    EUSART0_RX        = 11,
    EUSART0_TX        = 12,
    EUSART1_RX        = 13,
    EUSART1_TX        = 14,
    ICACHE0           = 16,
    BURTC             = 17,
    LETIMER0          = 18,
    SYSCFG            = 19,
    MPAHBRAM          = 20,
    LDMA              = 21,
    LFXO              = 22,
    LFRCO             = 23,
    ULFRCO            = 24,
    GPIO_ODD          = 25,
    GPIO_EVEN         = 26,
    I2C0              = 27,
    I2C1              = 28,
    EMUDG             = 29,
    AGC               = 30,
    BUFC              = 31,
    FRC_PRI           = 32,
    FRC               = 33,
    MODEM             = 34,
    PROTIMER          = 35,
    RAC_RSM           = 36,
    RAC_SEQ           = 37,
    HOSTMAILBOX       = 38,
    SYNTH             = 39,
    ACMP0             = 40,
    ACMP1             = 41,
    WDOG0             = 42,
    WDOG1             = 43,
    HFXO0             = 44,
    HFRCO0            = 45,
    HFRCOEM23         = 46,
    CMU               = 47,
    AES               = 48,
    IADC              = 49,
    MSC               = 50,
    DPLL0             = 51,
    EMUEFP            = 52,
    DCDC              = 53,
    PCNT0             = 54,
    SW0               = 55,
    SW1               = 56,
    SW2               = 57,
    SW3               = 58,
    KERNEL0           = 59,
    KERNEL1           = 60,
    M33CTI0           = 61,
    M33CTI1           = 62,
    FPUEXH            = 63,
    SEMBRX            = 65,
    SEMBTX            = 66,
    SYSRTC_APP        = 67,
    SYSRTC_SEQ        = 68,
    KEYSCAN           = 69,
    RFECA0            = 70,
    RFECA1            = 71,
    VDAC0             = 72,
    VDAC1             = 73,
    AHB2AHB0          = 74,
    AHB2AHB1          = 75,
}

// The handlers: cortex-m-rt's `device.x` defaults each to `DefaultHandler`.
#[cfg(all(feature = "efr32mg24", feature = "rt"))]
unsafe extern "C" {
    fn SMU_SECURE();
    fn SMU_S_PRIVILEGED();
    fn SMU_NS_PRIVILEGED();
    fn EMU();
    fn TIMER0();
    fn TIMER1();
    fn TIMER2();
    fn TIMER3();
    fn TIMER4();
    fn USART0_RX();
    fn USART0_TX();
    fn EUSART0_RX();
    fn EUSART0_TX();
    fn EUSART1_RX();
    fn EUSART1_TX();
    fn ICACHE0();
    fn BURTC();
    fn LETIMER0();
    fn SYSCFG();
    fn MPAHBRAM();
    fn LDMA();
    fn LFXO();
    fn LFRCO();
    fn ULFRCO();
    fn GPIO_ODD();
    fn GPIO_EVEN();
    fn I2C0();
    fn I2C1();
    fn EMUDG();
    fn AGC();
    fn BUFC();
    fn FRC_PRI();
    fn FRC();
    fn MODEM();
    fn PROTIMER();
    fn RAC_RSM();
    fn RAC_SEQ();
    fn HOSTMAILBOX();
    fn SYNTH();
    fn ACMP0();
    fn ACMP1();
    fn WDOG0();
    fn WDOG1();
    fn HFXO0();
    fn HFRCO0();
    fn HFRCOEM23();
    fn CMU();
    fn AES();
    fn IADC();
    fn MSC();
    fn DPLL0();
    fn EMUEFP();
    fn DCDC();
    fn PCNT0();
    fn SW0();
    fn SW1();
    fn SW2();
    fn SW3();
    fn KERNEL0();
    fn KERNEL1();
    fn M33CTI0();
    fn M33CTI1();
    fn FPUEXH();
    fn SEMBRX();
    fn SEMBTX();
    fn SYSRTC_APP();
    fn SYSRTC_SEQ();
    fn KEYSCAN();
    fn RFECA0();
    fn RFECA1();
    fn VDAC0();
    fn VDAC1();
    fn AHB2AHB0();
    fn AHB2AHB1();
}

/// The external interrupt vectors, which cortex-m-rt's `link.x` places after
/// the exception vectors.
#[cfg(all(feature = "efr32mg24", feature = "rt"))]
#[doc(hidden)]
#[unsafe(link_section = ".vector_table.interrupts")]
#[unsafe(no_mangle)]
pub static __INTERRUPTS: [Vector; IRQ_COUNT] = [
    Vector { handler: SMU_SECURE },
    Vector { handler: SMU_S_PRIVILEGED },
    Vector { handler: SMU_NS_PRIVILEGED },
    Vector { handler: EMU },
    Vector { handler: TIMER0 },
    Vector { handler: TIMER1 },
    Vector { handler: TIMER2 },
    Vector { handler: TIMER3 },
    Vector { handler: TIMER4 },
    Vector { handler: USART0_RX },
    Vector { handler: USART0_TX },
    Vector { handler: EUSART0_RX },
    Vector { handler: EUSART0_TX },
    Vector { handler: EUSART1_RX },
    Vector { handler: EUSART1_TX },
    Vector { _reserved: 0 },
    Vector { handler: ICACHE0 },
    Vector { handler: BURTC },
    Vector { handler: LETIMER0 },
    Vector { handler: SYSCFG },
    Vector { handler: MPAHBRAM },
    Vector { handler: LDMA },
    Vector { handler: LFXO },
    Vector { handler: LFRCO },
    Vector { handler: ULFRCO },
    Vector { handler: GPIO_ODD },
    Vector { handler: GPIO_EVEN },
    Vector { handler: I2C0 },
    Vector { handler: I2C1 },
    Vector { handler: EMUDG },
    Vector { handler: AGC },
    Vector { handler: BUFC },
    Vector { handler: FRC_PRI },
    Vector { handler: FRC },
    Vector { handler: MODEM },
    Vector { handler: PROTIMER },
    Vector { handler: RAC_RSM },
    Vector { handler: RAC_SEQ },
    Vector { handler: HOSTMAILBOX },
    Vector { handler: SYNTH },
    Vector { handler: ACMP0 },
    Vector { handler: ACMP1 },
    Vector { handler: WDOG0 },
    Vector { handler: WDOG1 },
    Vector { handler: HFXO0 },
    Vector { handler: HFRCO0 },
    Vector { handler: HFRCOEM23 },
    Vector { handler: CMU },
    Vector { handler: AES },
    Vector { handler: IADC },
    Vector { handler: MSC },
    Vector { handler: DPLL0 },
    Vector { handler: EMUEFP },
    Vector { handler: DCDC },
    Vector { handler: PCNT0 },
    Vector { handler: SW0 },
    Vector { handler: SW1 },
    Vector { handler: SW2 },
    Vector { handler: SW3 },
    Vector { handler: KERNEL0 },
    Vector { handler: KERNEL1 },
    Vector { handler: M33CTI0 },
    Vector { handler: M33CTI1 },
    Vector { handler: FPUEXH },
    Vector { _reserved: 0 },
    Vector { handler: SEMBRX },
    Vector { handler: SEMBTX },
    Vector { handler: SYSRTC_APP },
    Vector { handler: SYSRTC_SEQ },
    Vector { handler: KEYSCAN },
    Vector { handler: RFECA0 },
    Vector { handler: RFECA1 },
    Vector { handler: VDAC0 },
    Vector { handler: VDAC1 },
    Vector { handler: AHB2AHB0 },
    Vector { handler: AHB2AHB1 },
];

/// One entry of the external interrupt vector table.
#[derive(Clone, Copy)]
#[repr(C)]
pub union Vector {
    /// A reserved line's entry.
    _reserved: usize,
    /// The handler of the line.
    handler:   unsafe extern "C" fn(),
}

// SAFETY: interrupt numbers are the device IRQn values.
unsafe impl InterruptNumber for Interrupt {
    #[inline]
    #[expect(clippy::as_conversions, reason = "the discriminant of a `repr(u16)` enum is only read with `as`")]
    fn number(self) -> u16 { self as u16 }
}
