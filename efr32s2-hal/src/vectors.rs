//! Interrupt vector table (`__INTERRUPTS`) and `Interrupt` numbers.
//!
//! Generated from the GSDK 4.5.0 device headers (`IRQn_Type`). Enable the
//! `rt` feature: the build script then puts the matching `link/<chip>/device.x`
//! on the linker's search path for cortex-m-rt's `link.x`. Handlers are
//! overridden by defining an `extern "C"` function with the vector name.
//!
//! # Handlers in RAM
//!
//! An MSC erase or program burst holds every fetch from flash for
//! milliseconds (`flash`). With `rt` on the target, unless the feature
//! `flash-isr` is on, the image therefore keeps running its radio, host-link
//! and time-base handlers during one: the build script puts
//! `efr32s2-ram-isr.x` (`link/<chip>/ram-isr.x`) on the linker's search path,
//! which the image's `memory.x` includes. It links the handlers and
//! everything they call (`.ram_isr`) into RAM and reserves a RAM copy of the
//! vector table (`.ram_vectors`). This module's `__pre_init`, which
//! cortex-m-rt runs right after reset, before it initialises `.data` and
//! `.bss`, copies both from flash, points VTOR at the copy and prepares the
//! deferred wake (`SW0`, the lowest priority; `waker`). Every other handler
//! (`HardFault`, `DefaultHandler`, `SW0`) stays in flash: the MSC operations
//! mask the deferred wake (`BASEPRI`), and the others never run while one is
//! in progress unless something already failed.
//!
//! The copies are in SRAM, which the program writes. Once `__pre_init` has
//! made them, an image protects them with the MPU ([`crate::mpu`]): the RAM
//! code and the vector copy become one read-only, executable region, every
//! other RAM byte read-write and execute-never. A stray write to a handler or
//! a vector then faults instead of corrupting it silently, and a jump into
//! data RAM faults instead of running it. Nothing writes the vector copy
//! after `__pre_init`: no handler is installed at run time (cortex-m-rt and
//! the executor only read VTOR's table).
//!
//! With `flash-isr` the HAL's other RAM routines (the flash driver's erase
//! and program loops, the sleep's `WFI`: `.ram_code`) still run from RAM,
//! in a section of their own that this module's `__pre_init` copies too, so
//! that the MPU can make them the only executable RAM there.
//!
//! [`active_table`] is the table VTOR must point at, for an image that sets
//! VTOR itself (behind a bootloader).

use cortex_m::interrupt::InterruptNumber;

/// Words of the EFR32MG24 vector table: 16 exception vectors, then the
/// external interrupts.
#[cfg(feature = "efr32mg24")]
pub const VECTOR_WORDS: usize = 16 + IRQ_COUNT;
/// Whether the handlers stay in flash (feature `flash-isr`, the A/B
/// fallback of the RAM handlers), so that an image can name the variant it
/// is.
pub const FLASH_ISR: bool = cfg!(feature = "flash-isr");

/// The priority of the deferred wake (`SW0`): the lowest, below every
/// handler in RAM (they keep the reset value, 0). An MSC operation masks it
/// with `BASEPRI` ([`MSC_BASEPRI`]).
pub const DEFERRED_PRIORITY: u8 = 0xF0;
/// `BASEPRI` while the MSC is busy: masks every priority but 0, the handlers
/// in RAM keep running and the flash-resident deferred wake waits.
pub const MSC_BASEPRI: u8 = 0x10;
/// `SCB_VTOR`.
#[cfg(ram_isr)]
const SCB_VTOR: u32 = 0xE000_ED08;
/// `NVIC_IPR` byte of `SW0` (IRQ 55).
#[cfg(ram_isr)]
const NVIC_IPR_SW0: u32 = 0xE000_E400 + 55;
/// `NVIC_ISER1`: enables IRQs 32..=63.
#[cfg(ram_isr)]
const NVIC_ISER1: u32 = 0xE000_E104;
/// `SW0` in `NVIC_ISER1`.
#[cfg(ram_isr)]
const SW0_BIT: u32 = 1 << (55 - 32);

#[cfg(ram_isr)]
unsafe extern "C" {
    /// The RAM copy of the vector table (`ram-isr.x`).
    static __ram_vector_table: u32;
}

// With `flash-isr`: runs from `Reset` before `.data`/`.bss` are
// initialised, so it touches no static, and copies the HAL's RAM routines
// (`.ram_code`, `__sicopy_code` to `__sram_code..__ecopy_code`) by words.
#[cfg(all(ram_code, not(ram_isr)))]
core::arch::global_asm!(
    ".section .text.__pre_init,\"ax\",%progbits",
    ".global __pre_init",
    ".type __pre_init,%function",
    ".thumb_func",
    "__pre_init:",
    "ldr r0, =__sram_code",
    "ldr r1, =__ecopy_code",
    "ldr r2, =__sicopy_code",
    "0:",
    "cmp r1, r0",
    "beq 1f",
    "ldm r2!, {{r3}}",
    "stm r0!, {{r3}}",
    "b 0b",
    "1:",
    "bx lr",
    ".size __pre_init, . - __pre_init",
);

// Runs from `Reset` before `.data`/`.bss` are initialised, so it touches no
// static: it copies `.ram_isr` (`__siram_isr` to `__sram_isr..__eram_isr`)
// and the vector table to RAM by words, points VTOR at the copy, and gives
// `SW0` (the deferred wake) the lowest priority and enables it. Nothing
// pends `SW0` before `main`.
#[cfg(ram_isr)]
core::arch::global_asm!(
    ".section .text.__pre_init,\"ax\",%progbits",
    ".global __pre_init",
    ".type __pre_init,%function",
    ".thumb_func",
    "__pre_init:",
    "ldr r0, =__sram_isr",
    "ldr r1, =__eram_isr",
    "ldr r2, =__siram_isr",
    "0:",
    "cmp r1, r0",
    "beq 1f",
    "ldm r2!, {{r3}}",
    "stm r0!, {{r3}}",
    "b 0b",
    "1:",
    "ldr r0, =__ram_vector_table",
    "ldr r1, =__vector_table",
    "movs r2, #{words}",
    "2:",
    "ldm r1!, {{r3}}",
    "stm r0!, {{r3}}",
    "subs r2, r2, #1",
    "bne 2b",
    "ldr r0, ={vtor}",
    "ldr r1, =__ram_vector_table",
    "str r1, [r0]",
    "ldr r0, ={ipr}",
    "movs r1, #{priority}",
    "strb r1, [r0]",
    "ldr r0, ={iser}",
    "ldr r1, ={sw0}",
    "str r1, [r0]",
    "dsb",
    "isb",
    "bx lr",
    ".size __pre_init, . - __pre_init",
    words = const VECTOR_WORDS,
    vtor = const SCB_VTOR,
    ipr = const NVIC_IPR_SW0,
    priority = const DEFERRED_PRIORITY,
    iser = const NVIC_ISER1,
    sw0 = const SW0_BIT,
);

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

/// The vector table VTOR must point at, if not the image's own flash table
/// (`__vector_table`): the RAM copy (`.ram_vectors`), which `__pre_init`
/// filled, while the handlers are in RAM.
#[cfg(ram_isr)]
#[inline]
#[must_use = "the address is only read"]
pub fn active_table() -> Option<u32> { u32::try_from((&raw const __ram_vector_table).addr()).ok() }

/// The vector table VTOR must point at, if not the image's own flash table:
/// with the feature `flash-isr` (or off the target) it is the flash table.
#[cfg(not(ram_isr))]
#[inline]
#[must_use = "the address is only read"]
pub const fn active_table() -> Option<u32> { None }
