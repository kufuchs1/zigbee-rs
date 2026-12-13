//! Build script, with the `rt` feature (an image):
//!
//! * the selected chip's interrupt names (`link/<chip>/device.x`, included by
//!   cortex-m-rt's `link.x` under its `device` feature) are copied to `OUT_DIR`
//!   and put on the linker's search path, as svd2rust device crates do. An
//!   image that depends on this crate through a git dependency then needs no
//!   path into Cargo's checkout;
//! * so is `efr32s2-ram-isr.x`, which the image's `memory.x` includes: on the
//!   target it is `link/<chip>/ram-isr.x`, the RAM section of the interrupt
//!   handlers that keep running while the flash is erased or programmed
//!   (`vectors`), and the script sets the `ram_isr` cfg those handlers are
//!   placed with. With the feature `flash-isr` the copy only links the HAL's
//!   other RAM routines (`.ram_code`: the flash driver's loops, the sleep's
//!   `WFI`) into a RAM section of their own, and the handlers stay in flash.
//!   Either script sets the `ram_code` cfg those routines are placed with and
//!   bounds the RAM code the MPU makes read-only and executable
//!   (`__sram_code..__eram_code`, `mpu`). Off the target the copy is an empty
//!   script.

use std::{
    env,
    fs,
    io,
    path::{Path, PathBuf},
};

/// The script `efr32s2-ram-isr.x` is with `flash-isr`: the handlers stay
/// where cortex-m-rt puts them, and the handlers' RAM code bounds name an
/// empty range (an image may test a PC against them). The HAL's other RAM
/// routines (`.ram_code`) go to `.ram_code` at the start of the image's RAM,
/// loaded right after the flash vector table, which `vectors::__pre_init`
/// copies; `.ram_code_end` rounds the MPU region's end up to its 32-byte
/// granule, as `link/<chip>/ram-isr.x` does.
const FLASH_ISR_SCRIPT: &str = "\
/* efr32s2-hal feature `flash-isr`: the interrupt handlers stay in flash; the
 * HAL's other RAM routines (`.ram_code`) run from RAM. */
SECTIONS
{
  .ram_code : ALIGN(4)
  {
    . = ALIGN(4);
    __sram_code = .;
    *(.ram_code .ram_code.*);
    . = ALIGN(4);
    __ecopy_code = .;
  } > RAM AT> FLASH

  .ram_code_end (NOLOAD) : ALIGN(32)
  {
    __eram_code = .;
  } > RAM
}
INSERT BEFORE .text;

__sicopy_code = LOADADDR(.ram_code);
_stext = ALIGN(LOADADDR(.ram_code) + SIZEOF(.ram_code), 32);
__sram_isr = 0;
__eram_isr = 0;

ASSERT(__sram_code % 4 == 0 && __ecopy_code % 4 == 0 && __sicopy_code % 4 == 0,
  \"efr32s2-hal: .ram_code is word aligned (copied by words)\");
ASSERT(__eram_code % 32 == 0 && __eram_code >= __ecopy_code && __eram_code - __ecopy_code < 32,
  \"efr32s2-hal: the RAM code region ends on the first MPU granule after .ram_code\");
";

/// The script `efr32s2-ram-isr.x` is off the target, where nothing links an
/// image.
const HOST_SCRIPT: &str = "/* efr32s2-hal off the target: no image. */\n";

/// Copies the chip's `device.x` and the handlers' RAM section to `OUT_DIR`
/// and adds `OUT_DIR` to the linker search path; sets the `ram_code` cfg on
/// the target, and the `ram_isr` cfg unless `flash-isr` is on. Does nothing
/// without `rt` or without a chip feature (the crate itself stops the build
/// with a `compile_error!` then).
fn main() -> io::Result<()> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(ram_isr)");
    println!("cargo::rustc-check-cfg=cfg(ram_code)");
    if env::var_os("CARGO_FEATURE_RT").is_none() {
        return Ok(());
    }
    let Some(chip) = env::var_os("CARGO_FEATURE_EFR32MG24").map(|_enabled| "efr32mg24") else {
        return Ok(());
    };
    let link = Path::new(env!("CARGO_MANIFEST_DIR")).join("link").join(chip);
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("Cargo sets OUT_DIR"))?);
    let device = link.join("device.x");
    fs::copy(&device, out.join("device.x"))?;
    println!("cargo::rerun-if-changed={}", device.display());
    let on_target = env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "none")
        && env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|arch| arch == "arm");
    let ram_isr = link.join("ram-isr.x");
    println!("cargo::rerun-if-changed={}", ram_isr.display());
    if !on_target {
        fs::write(out.join("efr32s2-ram-isr.x"), HOST_SCRIPT)?;
    } else if env::var_os("CARGO_FEATURE_FLASH_ISR").is_none() {
        fs::copy(&ram_isr, out.join("efr32s2-ram-isr.x"))?;
        println!("cargo::rustc-cfg=ram_isr");
        println!("cargo::rustc-cfg=ram_code");
    } else {
        fs::write(out.join("efr32s2-ram-isr.x"), FLASH_ISR_SCRIPT)?;
        println!("cargo::rustc-cfg=ram_code");
    }
    println!("cargo::rustc-link-search={}", out.display());
    Ok(())
}
