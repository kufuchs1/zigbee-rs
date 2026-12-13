/* EFR32MG24: the interrupt handlers that keep running while the flash is
 * erased or programmed, and the vector table, in RAM (efr32s2-hal
 * `vectors`; the feature `flash-isr` leaves both in flash). The image's
 * memory.x includes this script (`INCLUDE efr32s2-ram-isr.x`, from the
 * HAL's build script on the linker's search path).
 *
 * An MSC erase or program burst holds every instruction and data fetch
 * from flash until it is done (milliseconds). Code and data the radio's
 * Imm-Ack chain (FRC, TIMER0, RAC_RSM), the host link (USART0_RX,
 * USART0_TX, LDMA) and the time base (SYSRTC_APP) use therefore live in
 * `.ram_isr`:
 *
 *   - the HAL's functions on those paths, placed with
 *     `#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]`;
 *   - the memory functions of compiler_builtins they call for frame
 *     copies (`memcpy`, `memset` and their `__aeabi_*` entry points), by
 *     section name below; the rest of the image runs them from RAM too;
 *   - the HAL's other RAM routines (`.ram_code`): the flash driver's erase
 *     and program loops, which must not fetch from the flash they wait
 *     on, and the sleep's `WFI`.
 *
 * `.ram_isr` is linked at the start of the image's RAM and loaded right
 * after the flash vector table (`.text` moves up behind it); `.ram_vectors`
 * is the RAM copy of the vector table (VTOR, 512-byte aligned for the 92
 * xG24 vectors). Both are filled by the HAL's `__pre_init` before
 * cortex-m-rt initialises `.data`/`.bss` and enters `main`, which also
 * points VTOR at the copy. pmg24's tools/check-ram-isr.py proves from the
 * disassembly that nothing these handlers reach is in flash.
 *
 * `.ram_isr` and `.ram_vectors` are all the code and vectors in RAM: one
 * MPU region (efr32s2-hal `mpu`) makes them read-only and executable once
 * they are copied, every other RAM byte read-write and execute-never.
 * `.ram_code_end` rounds the region's end up to the MPU's 32-byte granule
 * (`__sram_code..__eram_code`), so nothing writable shares a granule with
 * the vector copy; the image's memory.x puts `.ram_isr` (its RAM origin) on
 * a granule as well.
 */
SECTIONS
{
  .ram_isr : ALIGN(4)
  {
    . = ALIGN(4);
    __sram_isr = .;
    *(.ram_isr .ram_isr.*);
    *(.ram_code .ram_code.*);
    *(.text.*17compiler_builtins3mem6memcpy* .text.*17compiler_builtins3mem6memset*);
    *(.text.*17compiler_builtins3mem7memmove*);
    *(.text.*17compiler_builtins3arm*___aeabi_memcpy* .text.*17compiler_builtins3arm*___aeabi_memset*);
    *(.text.*17compiler_builtins3arm*___aeabi_memclr* .text.*17compiler_builtins3arm*___aeabi_memmove*);
    *(.text.memcpy .text.memset .text.memmove);
    *(.text.__aeabi_memcpy .text.__aeabi_memcpy4 .text.__aeabi_memcpy8);
    *(.text.__aeabi_memset .text.__aeabi_memset4 .text.__aeabi_memset8);
    *(.text.__aeabi_memclr .text.__aeabi_memclr4 .text.__aeabi_memclr8);
    . = ALIGN(4);
    __eram_isr = .;
  } > RAM AT> FLASH

  .ram_vectors (NOLOAD) : ALIGN(512)
  {
    __ram_vector_table = .;
    . += SIZEOF(.vector_table);
    __eram_vector_table = .;
  } > RAM

  /* The end of the RAM code region, on the MPU's granule: `.data` starts
   * here. */
  .ram_code_end (NOLOAD) : ALIGN(32)
  {
    __eram_code = .;
  } > RAM
}
INSERT BEFORE .text;

/* The RAM code region the MPU makes read-only and executable. */
__sram_code = __sram_isr;

/* The load image of `.ram_isr`, copied by `__pre_init`. */
__siram_isr = LOADADDR(.ram_isr);
/* `.text` follows the load image of `.ram_isr` (cortex-m-rt's link.x
 * would put it right after the vector table). */
_stext = ALIGN(LOADADDR(.ram_isr) + SIZEOF(.ram_isr), 32);

ASSERT(__sram_isr % 4 == 0 && __eram_isr % 4 == 0 && __siram_isr % 4 == 0,
  "efr32s2-hal: .ram_isr is word aligned (copied by words)");
ASSERT(__ram_vector_table % 512 == 0,
  "efr32s2-hal: the RAM vector table is 512-byte aligned (VTOR, 92 vectors)");
ASSERT(SIZEOF(.ram_vectors) == SIZEOF(.vector_table),
  "efr32s2-hal: the RAM vector table holds the whole vector table");
ASSERT(SIZEOF(.ram_isr) > 0,
  "efr32s2-hal: the interrupt handlers are in .ram_isr");
ASSERT(__eram_code % 32 == 0 && __eram_code >= __eram_vector_table && __eram_code - __eram_vector_table < 32,
  "efr32s2-hal: the RAM code region ends on the first MPU granule after the vector copy");
