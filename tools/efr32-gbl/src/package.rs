//! A linked application ELF packaged for the Gecko bootloader.

use crate::{
    elf,
    failure::GblError,
    gbl,
    startup::{self, GeckoBoot, GeckoTarget, Properties},
    word,
};
use alloc::{format, vec::Vec};

/// Everything below this address counts as flash when the image is taken
/// from the ELF (SRAM starts at `0x2000_0000`), so that a stray segment
/// outside the application window is refused, not lost.
const FLASH_LIMIT: u32 = 0x2000_0000;

/// A packaged application.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Package {
    /// The load address of the image: the start of the application space.
    pub base:       u32,
    /// What the bootloader's start-up check found.
    pub boot:       GeckoBoot,
    /// The ELF with vector word 13 pointing at the properties.
    pub elf:        Vec<u8>,
    /// The plain GBL3.
    pub gbl:        Vec<u8>,
    /// The image the GBL programs, as the ELF loads it.
    pub image:      Vec<u8>,
    /// The application's `ApplicationProperties_t`.
    pub properties: Properties,
}

/// Packages the application `elf` for the bootloader of `target`, with the
/// application ending at `app_end` (an NV window above it stays untouched)
/// and the metadata record `metadata`.
///
/// The image must start exactly at the application space and end at or
/// below `app_end`: nothing goes into the bootloader below it or the NV
/// window above it. Vector word 13 is set to the single
/// `ApplicationProperties_t`, which must declare no signature or a CRC-32
/// one ([`startup::SIGNATURE_CRC32`]); for a CRC-32 the image must end with
/// the slot for it, which is filled with the CRC of everything before it
/// (word 13 and `signatureLocation` included). The written GBL is parsed back
/// and its program data compared with the image, and the ELF comes back
/// with the same words patched.
///
/// # Errors
///
/// Any of those rules broken, or an ELF that cannot be read.
#[inline]
pub fn package(elf: &[u8], target: &GeckoTarget, app_end: u32, metadata: Option<&[u8]>) -> Result<Package, GblError> {
    if app_end <= target.app_space_start || app_end > target.flash_end {
        return Err(GblError::Layout(format!(
            "application end {app_end:#010x} outside {:#010x}..={:#010x}",
            target.app_space_start, target.flash_end
        )));
    }
    let (base, mut image) = elf::flash_image(elf, &(0..FLASH_LIMIT))?;
    if base != target.app_space_start {
        return Err(GblError::Layout(format!(
            "image starts at {base:#010x}, not at the application start {:#010x}",
            target.app_space_start
        )));
    }
    let end = word::end(base, image.len());
    if end > u64::from(app_end) {
        return Err(GblError::Layout(format!("image ends at {end:#x}, past the application end {app_end:#010x}")));
    }
    let properties = startup::prepare_app_image(&mut image, base, &target.sram)?;
    // Stricter than the bootloader, which allows the whole flash: the
    // reset vector must lie in the application window.
    let boot = startup::gecko_boot_check(&image, base, &target.clone().ending_at(app_end))?;
    let gbl = gbl::write(&properties.app, base, &image, metadata)?;
    let parsed = gbl::parse(&gbl)?;
    if gbl::program_image(&parsed).as_ref() != Some(&(base, image.clone())) || parsed.metadata.as_deref() != metadata {
        return Err(GblError::Layout("the written GBL does not program the image".into()));
    }
    let mut patched = elf.to_vec();
    let vector = word::address(base, startup::APP_PROPERTIES_VECTOR_WORD * 4)
        .ok_or(GblError::BadVectorTable("vector word 13 outside the address space"))?;
    elf::patch_word(&mut patched, vector, properties.address)?;
    if properties.signature_type == startup::SIGNATURE_CRC32 {
        let field = word::address(properties.address, startup::SIGNATURE_LOCATION_OFFSET)
            .ok_or_else(|| GblError::CrcSlot("signatureLocation outside the address space".into()))?;
        let slot = word::offset(base, properties.signature_location)
            .and_then(|at| word::read(&image, at))
            .ok_or_else(|| GblError::CrcSlot("the CRC-32 slot lies outside the image".into()))?;
        elf::patch_word(&mut patched, field, properties.signature_location)?;
        elf::patch_word(&mut patched, properties.signature_location, slot)?;
    }
    if elf::flash_image(&patched, &(0..FLASH_LIMIT))? != (base, image.clone()) {
        return Err(GblError::Layout("the patched ELF does not load the image".into()));
    }
    Ok(Package { base, boot, elf: patched, gbl, image, properties })
}

#[cfg(test)] mod tests;
