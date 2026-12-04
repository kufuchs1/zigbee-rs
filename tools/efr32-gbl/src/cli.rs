//! The command line of `efr32-gbl`, shared with the product tools that wrap
//! it with their own layout ([`Defaults`]).
//!
//! ```text
//! app --elf <ELF> --out <GBL> [--elf-out <ELF>] [--baudrate <N> | --metadata <FILE>]
//!     [--app-start <A>] [--app-end <B>]
//!     packages the application: writes the GBL (plain GBL3 for the Gecko
//!     UART/XMODEM bootloader) and, with --elf-out, the ELF with vector
//!     word 13 pointing at the properties (and, for a CRC-32 signature,
//!     signatureLocation and the CRC in the image's last word). --app-start may move the
//!     application up, never into the bootloader. --baudrate writes the Nabu Casa
//!     metadata record for that line rate; --metadata stores a file as it is.
//! clear --out <GBL> [--from <A>] [--to <B>]
//!     writes a GBL that only erases [A, B) (default: the NV window), e.g.
//!     before going back to a stock `EmberZNet` image; no application record
//! parse <GBL>
//!     verifies the CRC and lists the records, the application data, the
//!     program ranges, the metadata, signature and encryption records; an
//!     application GBL for the application space must also pass the Gecko
//!     bootloader's start-up checks
//! ```

use crate::{
    gbl,
    metadata::NabuCasa,
    package,
    startup::{self, GeckoTarget},
    word,
};
use alloc::{
    format,
    string::{String, ToString as _},
    vec::Vec,
};
use core::fmt::Write as _;
use std::fs;

/// The layout and the metadata a tool packages for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Defaults<'text> {
    /// The end of the application window: the start of the NV window.
    pub app_end:      u32,
    /// The `EmberZNet` version of the metadata record.
    pub ezsp_version: Option<&'text str>,
    /// The firmware type of the metadata record.
    pub fw_type:      &'text str,
    /// The variant of the metadata record.
    pub fw_variant:   Option<&'text str>,
    /// The program's name, for the usage text.
    pub name:         &'text str,
    /// The flash page size: what an erase covers.
    pub page:         u32,
    /// The bootloader's view of the part.
    pub target:       GeckoTarget,
}

impl<'text> Defaults<'text> {
    /// The EFR32MG24 F1536 above a 24 KiB Gecko bootloader, with the
    /// application ending at `app_end` below the NV window, packaged by the
    /// program `name` as firmware type `fw_type`.
    #[inline]
    #[must_use = "it only builds the layout"]
    pub const fn mg24_f1536(name: &'text str, app_end: u32, fw_type: &'text str) -> Self {
        Self {
            app_end,
            ezsp_version: None,
            fw_type,
            fw_variant: None,
            name,
            page: 8192,
            target: GeckoTarget::MG24_F1536,
        }
    }

    /// The usage text.
    #[inline]
    #[must_use = "it only formats the text"]
    pub fn usage(&self) -> String {
        format!(
            "usage: {name} app --elf <ELF> --out <GBL> [--elf-out <ELF>] [--baudrate <N> | --metadata <FILE>]\n\
             \x20      {pad} [--app-start <A>] [--app-end <B>]\n\
             \x20      {name} clear --out <GBL> [--from <A>] [--to <B>]\n\
             \x20      {name} parse <GBL>\n\
             application space {start:#010x}..{end:#010x}, NV window {end:#010x}..{flash:#010x}",
            name = self.name,
            pad = " ".repeat(self.name.len()),
            start = self.target.app_space_start,
            end = self.app_end,
            flash = self.target.flash_end,
        )
    }

    /// This layout with the metadata's `EmberZNet` version `ezsp_version`.
    #[inline]
    #[must_use = "it returns a new layout"]
    pub const fn with_ezsp_version(self, ezsp_version: &'text str) -> Self {
        Self { ezsp_version: Some(ezsp_version), ..self }
    }

    /// This layout with the metadata's variant `fw_variant`.
    #[inline]
    #[must_use = "it returns a new layout"]
    pub const fn with_fw_variant(self, fw_variant: &'text str) -> Self { Self { fw_variant: Some(fw_variant), ..self } }
}

/// The options of a command: `--name value` pairs, in order.
struct Options(Vec<(String, String)>);

impl Options {
    /// Splits `arguments` into pairs; every option takes a value.
    fn new<I>(mut arguments: I, known: &[&str]) -> Result<Self, String>
    where
        I: Iterator<Item = String>,
    {
        let mut pairs = Vec::new();
        while let Some(option) = arguments.next() {
            if !known.contains(&option.as_str()) {
                return Err(format!("unknown argument {option}"));
            }
            let value = arguments.next().ok_or_else(|| format!("{option} needs a value"))?;
            pairs.push((option, value));
        }
        Ok(Self(pairs))
    }

    /// The last value of `option`, as a number (decimal or `0x` hex, `_`
    /// allowed), or `default`.
    fn number(&self, option: &str, default: u32) -> Result<u32, String> {
        self.text(option)
            .map_or(Ok(default), |text| number(text).ok_or_else(|| format!("{option}: {text} is not a number")))
    }

    /// The last value of `option`.
    fn text(&self, option: &str) -> Option<&str> {
        self.0.iter().rev().find(|pair| pair.0 == option).map(|pair| pair.1.as_str())
    }
}

/// `text` as a number: decimal or `0x` hex, `_` allowed.
fn number(text: &str) -> Option<u32> {
    let digits = text.replace('_', "");
    digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .map_or_else(|| digits.parse().ok(), |hex| u32::from_str_radix(hex, 16).ok())
}

/// The bytes of the file `path`.
fn read(path: &str) -> Result<Vec<u8>, String> { fs::read(path).map_err(|error| format!("{path}: {error}")) }

/// Writes `data` to the file `path`.
fn write(path: &str, data: &[u8]) -> Result<(), String> {
    fs::write(path, data).map_err(|error| format!("{path}: {error}"))
}

/// Lowercase hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        // Writing to a `String` cannot fail.
        write!(out, "{byte:02x}").unwrap_or_default();
        out
    })
}

/// `app`: packages an application ELF.
fn app<I>(arguments: I, defaults: &Defaults<'_>) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    let options = Options::new(arguments, &[
        "--elf",
        "--out",
        "--elf-out",
        "--baudrate",
        "--metadata",
        "--app-start",
        "--app-end",
    ])?;
    let elf_path = options.text("--elf").ok_or("--elf is required")?;
    let out = options.text("--out").ok_or("--out is required")?;
    let start = options.number("--app-start", defaults.target.app_space_start)?;
    // Never the bootloader below the application space.
    if start < defaults.target.app_space_start {
        return Err(format!(
            "--app-start {start:#010x} lies in the bootloader below {:#010x}",
            defaults.target.app_space_start
        ));
    }
    let app_end = options.number("--app-end", defaults.app_end)?;
    let target = GeckoTarget::new(start, defaults.target.flash_end, defaults.target.sram.clone());
    let metadata = match (options.text("--metadata"), options.text("--baudrate")) {
        (Some(_), Some(_)) => return Err("--metadata and --baudrate exclude each other".into()),
        (Some(path), None) => Some(read(path)?),
        (None, Some(_)) => {
            let mut record = NabuCasa::new(defaults.fw_type, options.number("--baudrate", 0)?);
            record.ezsp_version = defaults.ezsp_version;
            record.fw_variant = defaults.fw_variant;
            Some(record.to_json().map_err(|error| error.to_string())?.into_bytes())
        },
        (None, None) => None,
    };
    let elf = read(elf_path)?;
    let package = package::package(&elf, &target, app_end, metadata.as_deref()).map_err(|error| error.to_string())?;
    write(out, &package.gbl)?;
    if let Some(path) = options.text("--elf-out") {
        write(path, &package.elf)?;
    }
    let props = package.properties;
    let check = if props.signature_type == startup::SIGNATURE_CRC32 {
        format!("CRC-32 {:#010x} at {:#010x}", package.boot.image_crc.unwrap_or_default(), props.signature_location)
    } else {
        "none".into()
    };
    Ok(format!(
        "{out}: image {:#010x}..{:#010x} ({} B), properties at {:#010x} v{:#06x}, app type {:#x} version {:#010x}, \
         product ID {}, application check {check}, metadata {}, GBL {} B (plain, unsigned)",
        package.base,
        word::end(package.base, package.image.len()),
        package.image.len(),
        props.address,
        props.struct_version,
        props.app.app_type,
        props.app.version,
        hex(&props.app.product_id),
        metadata.as_deref().map_or_else(|| "none".into(), String::from_utf8_lossy),
        package.gbl.len(),
    ))
}

/// `clear`: writes a GBL that erases a range of the application space.
fn clear<I>(arguments: I, defaults: &Defaults<'_>) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    let options = Options::new(arguments, &["--out", "--from", "--to"])?;
    let out = options.text("--out").ok_or("--out is required")?;
    let erase = options.number("--from", defaults.app_end)?..options.number("--to", defaults.target.flash_end)?;
    // Never the bootloader below the application space.
    let allowed = defaults.target.app_space_start..defaults.target.flash_end;
    let gbl = gbl::write_erase(&erase, defaults.page, &allowed).map_err(|error| error.to_string())?;
    gbl::parse(&gbl).map_err(|error| format!("self-check of the written GBL failed: {error}"))?;
    write(out, &gbl)?;
    Ok(format!(
        "{out}: erases {:#010x}..{:#010x} ({} B), GBL {} B (plain, no application record)",
        erase.start,
        erase.end,
        erase.end.abs_diff(erase.start),
        gbl.len()
    ))
}

/// `parse`: describes and checks a GBL.
fn describe(path: &str, defaults: &Defaults<'_>) -> Result<String, String> {
    let data = read(path)?;
    let parsed = gbl::parse(&data).map_err(|error| error.to_string())?;
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    line(format!("{path}: {} B, CRC {:#010x} ok, type {:#010x}", data.len(), parsed.crc, parsed.gbl_type));
    for record in &parsed.records {
        line(format!("  {:#010x} at {:#08x}: {} B", record.tag, record.offset, record.body.len()));
    }
    if let Some(application) = parsed.application {
        line(format!(
            "  application: type {:#x}, version {:#010x}, capabilities {:#x}, product {}",
            application.app_type,
            application.version,
            application.capabilities,
            hex(&application.product_id)
        ));
    }
    for &(address, length) in &parsed.programs {
        line(format!("  program {address:#010x}..{:#010x}", word::end(address, length)));
    }
    if let Some(metadata) = parsed.metadata.as_deref() {
        line(format!("  metadata: {}", String::from_utf8_lossy(metadata)));
    }
    line(format!(
        "  signed: {}, encrypted: {}, updates bootloader/SE: {}",
        parsed.signed, parsed.encrypted, parsed.updates_bootloader
    ));
    if parsed.application.is_none() || parsed.encrypted {
        return Ok(out);
    }
    let target = &defaults.target;
    match gbl::program_image(&parsed) {
        Some((base, image)) if base == target.app_space_start => {
            let boot = startup::gecko_boot_check(&image, base, target).map_err(|error| error.to_string())?;
            let signature = if boot.properties.signature_type == startup::SIGNATURE_CRC32 {
                format!("CRC-32 at {:#010x}", boot.properties.signature_location)
            } else {
                "NONE".into()
            };
            line(format!(
                "  Gecko start-up check (application space {:#010x}): SP {:#010x}, reset {:#010x}, properties at \
                 {:#010x} v{:#06x}, signature {signature}: ok",
                target.app_space_start,
                boot.initial_sp,
                boot.reset_vector,
                boot.properties.address,
                boot.properties.struct_version
            ));
        },
        Some((base, _)) => {
            line(format!("  Gecko start-up check skipped: program starts at {base:#010x}, not the application space"));
        },
        None => {
            line("  Gecko start-up check skipped: compressed or no program records".into());
        },
    }
    Ok(out)
}

/// Runs the command `arguments` (without the program's name) for the layout
/// `defaults`: what it did, or why it failed.
///
/// # Errors
///
/// An unknown command or option, a file that cannot be read or written, or
/// an image or GBL that breaks a rule of [`package::package`] or
/// [`gbl::parse`].
#[inline]
pub fn run<I>(mut arguments: I, defaults: &Defaults<'_>) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    match arguments.next().as_deref() {
        Some("app") => app(arguments, defaults),
        Some("clear") => clear(arguments, defaults),
        Some("parse") => match (arguments.next(), arguments.next()) {
            (Some(path), None) => describe(&path, defaults),
            _ => Err(defaults.usage()),
        },
        _ => Err(defaults.usage()),
    }
}

#[cfg(test)] mod tests;
