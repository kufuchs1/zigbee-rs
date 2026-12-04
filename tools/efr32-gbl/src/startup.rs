//! The application side of the Gecko bootloader: `ApplicationData_t`,
//! `ApplicationProperties_t` and the checks the bootloader makes before it
//! starts an application.

use crate::{failure::GblError, word};
use alloc::format;
use core::ops::Range;

/// `APPLICATION_PROPERTIES_MAGIC`.
pub const APP_PROPERTIES_MAGIC: [u8; 16] =
    [0x13, 0xB7, 0x79, 0xFA, 0xC9, 0x25, 0xDD, 0xB7, 0xAD, 0xF3, 0xCF, 0xE0, 0xF1, 0xB6, 0x14, 0xB8];

/// Size of `ApplicationProperties_t` v1.2.
pub const APP_PROPERTIES_LEN: usize = 80;

/// The vector-table word that points at the properties (GSDK start-up files
/// and Commander use the reserved exception slot 13).
pub const APP_PROPERTIES_VECTOR_WORD: usize = 13;

/// Size of `ApplicationData_t`.
pub const APPLICATION_DATA_LEN: usize = 28;

/// The bytes of the vector table the bootloader keeps clear of the
/// properties (`startOfAppSpace + 64`).
pub const CORE_VECTORS_LEN: usize = 64;

/// `APPLICATION_SIGNATURE_NONE`.
pub const SIGNATURE_NONE: u32 = 0;

/// Offset of `ApplicationData_t` in `ApplicationProperties_t`.
const APP_OFFSET: usize = 28;

/// Offset of `signatureType` in `ApplicationProperties_t`.
const SIGNATURE_TYPE_OFFSET: usize = 20;

/// Offset of `structVersion` in `ApplicationProperties_t`.
const STRUCT_VERSION_OFFSET: usize = 16;

/// `ApplicationData_t`: what the GBL's application record carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApplicationData {
    /// `type`: `APPLICATION_TYPE_*` bits (1 = Zigbee).
    pub app_type:     u32,
    /// `capabilities`.
    pub capabilities: u32,
    /// `productId`.
    pub product_id:   [u8; 16],
    /// `version`.
    pub version:      u32,
}

impl ApplicationData {
    /// The record of `bytes` (at least [`APPLICATION_DATA_LEN`] long).
    #[inline]
    #[must_use = "it only decodes the record"]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            app_type:     word::read(bytes, 0)?,
            capabilities: word::read(bytes, 8)?,
            product_id:   bytes.get(12..APPLICATION_DATA_LEN)?.try_into().ok()?,
            version:      word::read(bytes, 4)?,
        })
    }

    /// A record of type `app_type`, version `version`, capabilities
    /// `capabilities` and product ID `product_id`.
    #[inline]
    #[must_use = "it only builds the record"]
    pub const fn new(app_type: u32, version: u32, capabilities: u32, product_id: [u8; 16]) -> Self {
        Self { app_type, capabilities, product_id, version }
    }

    /// The record's bytes.
    #[inline]
    #[must_use = "it only encodes the record"]
    pub fn to_bytes(&self) -> [u8; APPLICATION_DATA_LEN] {
        let mut out = [0_u8; APPLICATION_DATA_LEN];
        for (chunk, field) in
            out.as_chunks_mut::<4>().0.iter_mut().zip([self.app_type, self.version, self.capabilities])
        {
            chunk.copy_from_slice(&field.to_le_bytes());
        }
        if let Some(product) = out.get_mut(12..) {
            product.copy_from_slice(&self.product_id);
        }
        out
    }
}

/// The parts of `ApplicationProperties_t` the bootloader checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Properties {
    /// Bus address of the record.
    pub address:        u32,
    /// `app`.
    pub app:            ApplicationData,
    /// `signatureType`.
    pub signature_type: u32,
    /// `structVersion`: major in the low byte, minor in the next.
    pub struct_version: u32,
}

impl Properties {
    /// The record at byte offset `at` of `image`, which is loaded at `base`.
    fn at(image: &[u8], base: u32, at: usize) -> Option<Self> {
        let record = image.get(at..at.checked_add(APP_PROPERTIES_LEN)?)?;
        if record.get(..APP_PROPERTIES_MAGIC.len())? != APP_PROPERTIES_MAGIC {
            return None;
        }
        Some(Self {
            address:        word::address(base, at)?,
            app:            ApplicationData::from_bytes(record.get(APP_OFFSET..)?)?,
            signature_type: word::read(record, SIGNATURE_TYPE_OFFSET)?,
            struct_version: word::read(record, STRUCT_VERSION_OFFSET)?,
        })
    }
}

/// The memory map a resident Gecko bootloader checks an application against
/// (`mainBootloaderTable->startOfAppSpace`, `SRAM_BASE`/`SRAM_SIZE`, the end
/// of the application).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GeckoTarget {
    /// The first address of the application (its vector table).
    pub app_space_start: u32,
    /// The end of the flash an application may use.
    pub flash_end:       u32,
    /// `SRAM_BASE..=SRAM_BASE + SRAM_SIZE`: where the initial SP may be.
    pub sram:            Range<u32>,
}

impl GeckoTarget {
    /// EFR32MG24 F1536 above a 24 KiB Gecko bootloader (the stock SONOFF
    /// Dongle-M and Dongle-PMG24 layout): 256 KiB SRAM, the end of flash.
    pub const MG24_F1536: Self = Self::new(0x0800_6000, 0x0818_0000, 0x2000_0000..0x2004_0000);

    /// This target with the application ending at `flash_end`.
    #[inline]
    #[must_use = "it returns a new target"]
    pub const fn ending_at(self, flash_end: u32) -> Self { Self { flash_end, ..self } }

    /// The application at `app_space_start`, ending at `flash_end`, with its
    /// initial SP in `sram` (both ends included).
    #[inline]
    #[must_use = "it only builds the target"]
    pub const fn new(app_space_start: u32, flash_end: u32, sram: Range<u32>) -> Self {
        Self { app_space_start, flash_end, sram }
    }
}

/// What [`gecko_boot_check`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GeckoBoot {
    /// Vector word 0.
    pub initial_sp:   u32,
    /// The properties vector word 13 points at.
    pub properties:   Properties,
    /// Vector word 1.
    pub reset_vector: u32,
}

/// The single `ApplicationProperties_t` in `image` (loaded at `base`).
///
/// # Errors
///
/// [`GblError::NoAppProperties`] or [`GblError::AmbiguousAppProperties`].
#[inline]
pub fn find_app_properties(image: &[u8], base: u32) -> Result<Properties, GblError> {
    let mut found = (0..image.len()).step_by(4).filter_map(|at| Properties::at(image, base, at));
    let properties = found.next().ok_or(GblError::NoAppProperties)?;
    if found.next().is_some() {
        return Err(GblError::AmbiguousAppProperties);
    }
    Ok(properties)
}

/// Checks the vector table of `image` (loaded at `base`, initial SP in
/// `ram`, both ends included) and stores the address of its single
/// `ApplicationProperties_t` in vector word 13, as GSDK start-up code does.
///
/// # Errors
///
/// A vector table that cannot start, no or several properties, or a word 13
/// that already points elsewhere.
#[inline]
pub fn prepare_app_image(image: &mut [u8], base: u32, ram: &Range<u32>) -> Result<Properties, GblError> {
    let sp = word::read(image, 0).ok_or(GblError::BadVectorTable("image shorter than the core vectors"))?;
    let reset = word::read(image, 4).ok_or(GblError::BadVectorTable("image shorter than the core vectors"))?;
    if image.len() < CORE_VECTORS_LEN {
        return Err(GblError::BadVectorTable("image shorter than the core vectors"));
    }
    if sp <= ram.start || sp > ram.end {
        return Err(GblError::BadVectorTable("initial SP outside RAM"));
    }
    let entry = u64::from(reset & !1);
    if reset & 1 == 0 || entry < u64::from(base) || entry >= word::end(base, image.len()) {
        return Err(GblError::BadVectorTable("reset vector outside the image or not Thumb"));
    }
    let properties = find_app_properties(image, base)?;
    let at = APP_PROPERTIES_VECTOR_WORD * 4;
    let current = word::read(image, at).ok_or(GblError::BadVectorTable("image shorter than the core vectors"))?;
    if current != 0 && current != properties.address {
        return Err(GblError::Word13Conflict { expected: properties.address, found: current });
    }
    word::write(image, at, properties.address)
        .ok_or(GblError::BadVectorTable("image shorter than the core vectors"))?;
    Ok(properties)
}

/// The checks of the Gecko bootloader's `bootload_verifyApplication` for an
/// application without secure boot, made strict: the application must carry
/// `ApplicationProperties_t`.
///
/// The rules are those of GSDK `core/btl_bootload.c`; the 2.4.x bootloaders
/// of GSDK 4.4 (e.g. the stock Dongle-M's v2.04.02) take the same path.
///
/// - initial SP inside SRAM (`SRAM_BASE..=SRAM_BASE + SRAM_SIZE`);
/// - reset vector inside the application space, Thumb;
/// - vector word 13 at or above `startOfAppSpace + 64`, inside the image,
///   pointing at the properties magic;
/// - struct version major 1 (`APPLICATION_PROPERTIES_VERSION_MAJOR` of every
///   GSDK 3.x and 4.x bootloader);
/// - signature type NONE: the bootloader starts it without verification.
///
/// `image` is the program data at `base`, which must be the start of the
/// application space.
///
/// # Errors
///
/// [`GblError::GeckoBoot`] with the rule the image breaks.
#[inline]
pub fn gecko_boot_check(image: &[u8], base: u32, target: &GeckoTarget) -> Result<GeckoBoot, GblError> {
    let fail = |what| Err(GblError::GeckoBoot(what));
    if base != target.app_space_start {
        return fail(format!(
            "image at {base:#010x}, the application space starts at {:#010x}",
            target.app_space_start
        ));
    }
    let (Some(sp), Some(reset), Some(props)) =
        (word::read(image, 0), word::read(image, 4), word::read(image, APP_PROPERTIES_VECTOR_WORD * 4))
    else {
        return fail("image shorter than the vector table".into());
    };
    if sp < target.sram.start || sp > target.sram.end {
        return fail(format!("initial SP {sp:#010x} outside SRAM"));
    }
    if reset < target.app_space_start || reset > target.flash_end || reset & 1 == 0 {
        return fail(format!("reset vector {reset:#010x} outside the application or not Thumb"));
    }
    let first = word::address(target.app_space_start, CORE_VECTORS_LEN).unwrap_or(u32::MAX);
    let found = (props >= first)
        .then(|| word::offset(base, props))
        .flatten()
        .filter(|_at| word::end(props, APP_PROPERTIES_LEN) <= word::end(base, image.len()))
        .and_then(|at| Properties::at(image, base, at));
    let Some(properties) = found else {
        return fail(format!("vector word 13 ({props:#010x}) does not point at properties inside the image"));
    };
    if properties.struct_version & 0xFF != 1 {
        return fail(format!("ApplicationProperties_t version {:#06x}: major must be 1", properties.struct_version));
    }
    if properties.signature_type != SIGNATURE_NONE {
        return fail(format!("signature type {} needs verification by the bootloader", properties.signature_type));
    }
    Ok(GeckoBoot { initial_sp: sp, properties, reset_vector: reset })
}
