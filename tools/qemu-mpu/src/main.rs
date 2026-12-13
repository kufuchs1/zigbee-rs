//! The MPU protection of efr32s2-hal on a Cortex-M33 (QEMU mps2-an505).
//!
//! The image links the HAL as the PMG24 image does (`rt`: its `__pre_init`
//! copies the RAM code and the vector table and points VTOR at the copy,
//! `efr32s2-ram-isr.x` places them), plans the regions with
//! [`efr32s2_hal::mpu::Plan`] for QEMU's memory and programs them with
//! [`efr32s2_hal::mpu::enable`], the code the firmware runs. It then proves:
//!
//! * before the MPU: code in data RAM and in the execute-never flash window
//!   runs (the controls);
//! * the MPU is on with the plan's registers (`MPU_CTRL` reads back);
//! * a function and an interrupt handler in the RAM code run, the handler
//!   through the RAM vector copy;
//! * a store to the RAM code, to the vector copy or to flash faults
//!   (`DACCVIOL`, `MMFAR` the address) and changes nothing;
//! * code in `.bss`, on the stack or in the execute-never flash window does not
//!   run (`IACCVIOL`);
//! * data RAM stays writable, and the handler still runs afterwards.
//!
//! As in the PMG24 image, the configurable fault handlers stay disabled: a
//! `MemManage` fault escalates to the `HardFault`, which runs with the MPU
//! off (`HFNMIENA` 0). This one records the fault and resumes after the
//! probe that raised it. The result goes out through semihosting; the exit
//! status is 0 only if every check passed.

#![no_std]
#![no_main]

use core::{
    arch::{asm, global_asm},
    hint::black_box,
    panic::PanicInfo,
    ptr,
    sync::atomic::{AtomicU32, Ordering},
};
use cortex_m::asm::{dsb, isb};
use cortex_m_rt::entry;
use efr32s2_hal::mpu::{self, Layout, Plan, Span};

/// `SCB_VTOR`.
const VTOR: usize = 0xE000_ED08;
/// `SCB_CFSR`.
const CFSR: usize = 0xE000_ED28;
/// `SCB_HFSR`.
const HFSR: usize = 0xE000_ED2C;
/// `SCB_MMFAR`.
const MMFAR: usize = 0xE000_ED34;
/// `MPU_CTRL`.
const MPU_CTRL: usize = 0xE000_ED94;
/// `NVIC_ISER0`.
const NVIC_ISER0: usize = 0xE000_E100;
/// `NVIC_ISPR0`.
const NVIC_ISPR0: usize = 0xE000_E200;
/// `CFSR.IACCVIOL`: an instruction fetch the MPU refused.
const IACCVIOL: u32 = 1 << 0_u32;
/// `CFSR.DACCVIOL`: a data access the MPU refused.
const DACCVIOL: u32 = 1 << 1_u32;
/// `CFSR.MMARVALID`: `MMFAR` holds the refused address.
const MMARVALID: u32 = 1 << 7_u32;
/// The interrupt whose handler runs from RAM: `TIMER1`, IRQ 5 of the
/// EFR32MG24's table (any line QEMU's NVIC implements serves).
const IRQ: u32 = 5;
/// `bx lr; bx lr`: code that returns at once, from wherever it runs.
const RETURN: u32 = 0x4770_4770;
/// The test's "flash" ([`memory.x`]): the application window, then an
/// execute-never window as the NV journals.
const FLASH: Span = Span::new(0x1000_0000, 0x1020_0000);
/// The application window.
const CODE: Span = Span::new(0x1000_0000, 0x1010_0000);
/// The execute-never window above it (SSRAM in QEMU, so the test writes
/// code there before the MPU is on).
const NV: usize = 0x1010_0000;
/// The test's "SRAM", the image's RAM after 32 bytes of retained records.
const SRAM: Span = Span::new(0x3800_0000, 0x3804_0000);
/// `SYS_WRITE0`: write a NUL-terminated string.
const SYS_WRITE0: u32 = 0x04;
/// `SYS_EXIT`.
const SYS_EXIT: u32 = 0x18;
/// `ADP_Stopped_ApplicationExit`: QEMU exits with status 0.
const EXIT_SUCCESS: u32 = 0x2_0026;
/// `ADP_Stopped_RunTimeErrorUnknown`: QEMU exits with status 1.
const EXIT_FAILURE: u32 = 0x2_0023;

/// Faults the `HardFault` handler recovered from.
static FAULTS: AtomicU32 = AtomicU32::new(0);
/// The `CFSR` of the last fault.
static FAULT_STATUS: AtomicU32 = AtomicU32::new(0);
/// The `MMFAR` of the last fault.
static FAULT_ADDRESS: AtomicU32 = AtomicU32::new(0);
/// Runs of the RAM handler.
static HANDLER_RUNS: AtomicU32 = AtomicU32::new(0);
/// Code in `.bss` (read-write, execute-never RAM).
static DATA_CODE: AtomicU32 = AtomicU32::new(0);
/// A word in flash.
static FLASH_WORD: u32 = 0x1234_5678;

unsafe extern "C" {
    /// The RAM copy of the vector table (efr32s2-hal `ram-isr.x`).
    static __ram_vector_table: u32;
    /// Stores `value` at `address`; the caller of a store the MPU refuses
    /// resumes after the call.
    fn probe_store(address: usize, value: u32);
    /// Calls the Thumb code at `address`; a fetch the MPU refuses resumes
    /// after the call.
    fn probe_call(address: usize);
}

// The probes, in flash, and the fault handler: thread mode runs on the main
// stack, whose frame the handler passes to `recover`.
global_asm!(
    ".section .text.qemu_mpu_probes,\"ax\",%progbits",
    ".global probe_store",
    ".type probe_store,%function",
    ".thumb_func",
    "probe_store:",
    "str r1, [r0]",
    "bx lr",
    ".size probe_store, . - probe_store",
    ".global probe_call",
    ".type probe_call,%function",
    ".thumb_func",
    "probe_call:",
    "push {{r4, lr}}",
    "orr r0, r0, #1",
    "blx r0",
    "pop {{r4, pc}}",
    ".size probe_call, . - probe_call",
    ".global HardFault",
    ".type HardFault,%function",
    ".thumb_func",
    "HardFault:",
    "mrs r0, msp",
    "b qemu_mpu_recover",
    ".size HardFault, . - HardFault",
);

/// The `HardFault` handler's body: records the fault (`CFSR`, `MMFAR`),
/// clears its status and resumes the interrupted code at its stacked return
/// address, i.e. after the probe call that faulted.
///
/// # Safety
///
/// `frame` is the basic exception frame on the main stack (r0-r3, r12, lr,
/// pc, xPSR), which the handler's exception return pops.
#[unsafe(no_mangle)]
unsafe extern "C" fn qemu_mpu_recover(frame: *mut u32) {
    let status = read(CFSR);
    FAULT_STATUS.store(status, Ordering::Relaxed);
    FAULT_ADDRESS.store(read(MMFAR), Ordering::Relaxed);
    FAULTS.fetch_add(1, Ordering::Relaxed);
    write(CFSR, status);
    write(HFSR, read(HFSR));
    let (lr, pc) = (frame.wrapping_add(5), frame.wrapping_add(6));
    // SAFETY: word 5 (lr) of the frame the caller passes.
    let return_address = unsafe { lr.read_volatile() };
    // SAFETY: word 6 (pc) of that frame.
    unsafe {
        pc.write_volatile(return_address & !1);
    }
}

/// A function in the RAM code.
#[unsafe(link_section = ".ram_isr")]
#[inline(never)]
const extern "C" fn ram_add(left: u32, right: u32) -> u32 { left.wrapping_add(right) }

/// The `TIMER1` handler, in the RAM code: counts its runs.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".ram_isr")]
extern "C" fn TIMER1() { HANDLER_RUNS.fetch_add(1, Ordering::Relaxed); }

/// Reads the word at `address`.
fn read(address: usize) -> u32 {
    // SAFETY: the test's addresses: system registers and words of this
    // image, mapped and aligned.
    unsafe { ptr::with_exposed_provenance::<u32>(address).read_volatile() }
}

/// Writes `value` to the system register at `address`.
fn write(address: usize, value: u32) {
    // SAFETY: a System Control Space register of the test's.
    unsafe { ptr::with_exposed_provenance_mut::<u32>(address).write_volatile(value) }
}

/// Semihosting call `operation` with `argument`.
fn semihost(operation: u32, argument: u32) -> u32 {
    let mut result = operation;
    // SAFETY: the semihosting trap; QEMU (`-semihosting`) serves it and
    // only reads the string `argument` points at.
    unsafe {
        asm!("bkpt 0xAB", inout("r0") result, in("r1") argument, options(nostack));
    };
    result
}

/// Prints the NUL-terminated `text`.
fn print(text: &[u8]) {
    let address = u32::try_from(text.as_ptr().addr()).unwrap_or_default();
    semihost(SYS_WRITE0, address);
}

/// Prints `ok` or `FAIL` and `name`; counts a failure.
fn check(name: &[u8], passed: bool, failures: &mut u32) {
    print(if passed { b"ok    \0" } else { b"FAIL  \0" });
    print(name);
    print(b"\n\0");
    if !passed {
        *failures = failures.saturating_add(1);
    }
}

/// Runs `probe` and reports whether exactly one fault with the `CFSR` bit
/// `expected` (and, for a data access, `MMFAR` = `address`) came of it.
fn faults(probe: impl FnOnce(), expected: u32, address: usize) -> bool {
    let before = FAULTS.load(Ordering::Relaxed);
    probe();
    let status = FAULT_STATUS.load(Ordering::Relaxed);
    let fault_address = usize::try_from(FAULT_ADDRESS.load(Ordering::Relaxed)).unwrap_or_default();
    let one = FAULTS.load(Ordering::Relaxed) == before.wrapping_add(1);
    let located = expected != DACCVIOL || (status & MMARVALID != 0 && fault_address == address);
    one && status & expected != 0 && located
}

/// Runs the RAM handler once (pends its interrupt) and reports whether it
/// ran.
fn handler_runs() -> bool {
    let before = HANDLER_RUNS.load(Ordering::Relaxed);
    write(NVIC_ISPR0, 1 << IRQ);
    dsb();
    isb();
    HANDLER_RUNS.load(Ordering::Relaxed) == before.wrapping_add(1)
}

/// The checks, in the order of the module documentation.
#[entry]
fn main() -> ! {
    let mut failures = 0;
    let vectors = (&raw const __ram_vector_table).addr();
    let ram_code = mpu::linked_ram_code();
    let ram_code_start = usize::try_from(ram_code.start()).unwrap_or_default();
    let vector_irq = vectors.wrapping_add(4 * (16 + 5));
    let handler = read(vector_irq) & !1;
    check(b"VTOR points at the RAM vector copy\0", usize::try_from(read(VTOR)) == Ok(vectors), &mut failures);
    check(
        b"the RAM handler's vector is in the RAM code\0",
        ram_code.start() <= handler && handler < ram_code.end(),
        &mut failures,
    );
    write(NVIC_ISER0, 1 << IRQ);

    // The controls: without the MPU, code goes into the NV window and runs
    // from it and from data RAM.
    DATA_CODE.store(RETURN, Ordering::Relaxed);
    let data_code = (&raw const DATA_CODE).addr();
    let controls = [
        // SAFETY: the "NV" window is QEMU SSRAM outside the image.
        faults(|| unsafe { probe_store(NV, RETURN) }, DACCVIOL, NV),
        // SAFETY: both hold `bx lr`.
        faults(|| unsafe { probe_call(data_code) }, IACCVIOL, 0),
        // SAFETY: as above.
        faults(|| unsafe { probe_call(NV) }, IACCVIOL, 0),
    ];
    check(
        b"without the MPU, code in .bss and the NV window runs\0",
        controls == [false; 3] && FAULTS.load(Ordering::Relaxed) == 0,
        &mut failures,
    );

    let planned = Plan::new(Layout::new(FLASH, CODE, SRAM, ram_code));
    check(b"the image layout has a plan\0", planned.is_ok(), &mut failures);
    let Ok(plan) = planned else { finish(failures) };
    // SAFETY: the plan is this image's: it runs from the application window
    // and the RAM code, writes only RAM outside the RAM code.
    let enabled = unsafe { mpu::enable(&plan) };
    check(b"the MPU programs and reads back\0", enabled.is_ok(), &mut failures);
    check(b"MPU_CTRL = PRIVDEFENA | ENABLE\0", read(MPU_CTRL) == mpu::CTRL, &mut failures);

    check(b"a function in the RAM code runs\0", black_box(ram_add)(2, 3) == 5, &mut failures);
    check(b"the RAM handler runs through the vector copy\0", handler_runs(), &mut failures);

    let code_word = read(ram_code_start);
    check(
        b"a store to the RAM code faults\0",
        // SAFETY: the store faults (or, without protection, lands in the RAM
        // code's first word, which the check below then finds).
        faults(|| unsafe { probe_store(ram_code_start, 0) }, DACCVIOL, ram_code_start),
        &mut failures,
    );
    check(b"... and leaves it unchanged\0", read(ram_code_start) == code_word, &mut failures);
    check(
        b"a store to the vector copy faults\0",
        // SAFETY: as above, the handler's vector.
        faults(|| unsafe { probe_store(vector_irq, 0) }, DACCVIOL, vector_irq),
        &mut failures,
    );
    check(b"... and leaves it unchanged\0", read(vector_irq) & !1 == handler, &mut failures);
    let flash_word = (&raw const FLASH_WORD).addr();
    check(
        b"a store to flash faults\0",
        // SAFETY: as above, a word of `.rodata`.
        faults(|| unsafe { probe_store(flash_word, 0) }, DACCVIOL, flash_word),
        &mut failures,
    );
    check(b"... and leaves it unchanged\0", read(flash_word) == 0x1234_5678, &mut failures);
    check(
        b"code in .bss does not run\0",
        // SAFETY: the fetch faults (or runs `bx lr`).
        faults(|| unsafe { probe_call(data_code) }, IACCVIOL, 0),
        &mut failures,
    );
    let stack_code = black_box([RETURN, RETURN]);
    let stack_address = (&raw const stack_code).addr();
    check(
        b"code on the stack does not run\0",
        // SAFETY: as above.
        faults(|| unsafe { probe_call(stack_address) }, IACCVIOL, 0),
        &mut failures,
    );
    check(
        b"code in the NV window does not run\0",
        // SAFETY: as above.
        faults(|| unsafe { probe_call(NV) }, IACCVIOL, 0),
        &mut failures,
    );
    DATA_CODE.store(0, Ordering::Relaxed);
    check(
        b"data RAM stays writable\0",
        DATA_CODE.load(Ordering::Relaxed) == 0 && FAULTS.load(Ordering::Relaxed) == 6,
        &mut failures,
    );
    check(b"the RAM handler still runs\0", handler_runs(), &mut failures);
    finish(failures)
}

/// Reports the result and stops QEMU: status 0 only without failures.
fn finish(failures: u32) -> ! {
    print(if failures == 0 { b"PASS: MPU protection on QEMU mps2-an505\n\0" } else { b"FAIL: see above\n\0" });
    loop {
        semihost(SYS_EXIT, if failures == 0 { EXIT_SUCCESS } else { EXIT_FAILURE });
    }
}

/// A panic ends the run as a failure.
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! { finish(1) }
