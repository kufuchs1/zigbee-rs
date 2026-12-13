/* QEMU mps2-an505 (Cortex-M33, Secure state): the image in ZBT SSRAM1's
 * Secure alias (0x1000_0000, where the Secure VTOR points out of reset),
 * its RAM in SSRAM2's Secure alias (0x3800_0000). The test treats
 * 0x1000_0000..0x1020_0000 as the "flash" (the application window below
 * 0x1010_0000, an execute-never window above it, as the NV journals) and
 * 0x3800_0000..0x3804_0000 as the "SRAM", with the first 32 bytes kept out
 * of the image as the PMG24 keeps its retained records. */
MEMORY
{
    FLASH : ORIGIN = 0x10000000, LENGTH = 1M
    RAM   : ORIGIN = 0x38000020, LENGTH = 256K - 32
}

/* The HAL's RAM handlers, RAM routines and vector copy, as in the PMG24
 * image. */
INCLUDE efr32s2-ram-isr.x
