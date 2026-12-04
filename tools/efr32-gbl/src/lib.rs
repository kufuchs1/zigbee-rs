//! GBL3 (Gecko Bootloader upgrade file) writer and reader, and the
//! application-image packaging the Gecko bootloader of an EFR32 Series 2 part
//! expects.
//!
//! Format (GSDK `platform/bootloader/parser/gbl/btl_gbl_format.h`): a
//! sequence of `{u32 tag, u32 length, length bytes}` records, little endian:
//!
//! | tag | record |
//! |---|---|
//! | `0x03A617EB` | header: `u32 version = 0x0300_0000`, `u32 type` (0 = plain; bit 0 AES-CCM encrypted, bit 8 ECDSA signed) |
//! | `0xF40A0AF4` | application: `ApplicationData_t` (type, version, capabilities, product ID) |
//! | `0xFD0303FD` | erase-and-program: `u32 address`, data |
//! | `0xF60808F6` | metadata (opaque to the bootloader; Nabu Casa flashers read JSON here) |
//! | `0xFC0404FC` | end: CRC-32 (IEEE, zlib) of every byte before the CRC |
//!
//! [`gbl::write`] reproduces Simplicity Commander 1v22p1 `gbl create --app
//! [--metadata]` byte for byte (the tests compare with Commander's output),
//! including its `0xFF` padding of the file to a multiple of four bytes after
//! the end record. Only plain (unsigned, unencrypted) GBLs are written;
//! [`gbl::parse`] reports signature, encryption, bootloader and SE-upgrade
//! records, so a host can refuse images that would replace the bootloader.
//!
//! [`package::package`] turns a linked application ELF into a GBL and checks
//! it against the resident bootloader's start-up rules ([`startup`]): the
//! program data must lie in the application window (never in the bootloader
//! below it nor in an NV window above it), carry exactly one
//! `ApplicationProperties_t`, and vector word 13 must point at it. An
//! application that declares a CRC-32 signature (`APPLICATION_SIGNATURE_CRC32`)
//! ends with the slot for it: the packager stores the CRC there, so the
//! bootloader checks the whole image at every start and stays in its menu
//! when any part is missing or changed. The ELF comes back with those words
//! set, so the `.elf`, `.bin`, `.hex` and `.gbl` of a build hold the same
//! image.
//!
//! Restored from zigbee-rs commit 09c82238 (`tools/efr32-gbl`) without the
//! ZRHP build record; the CLI is [`cli`].

// Const trait implementations of the standard library, so that const
// functions use `?`, the methods of Result, `TryFrom` and slice
// ranges like the rest of the code: the word readers and writers, the
// address arithmetic and the decoding of `ApplicationProperties_t` are const
// functions, and the word helpers are checked when the crate is built.
#![feature(const_cmp, const_convert, const_index, const_result_trait_fn, const_trait_impl, const_try)]

extern crate alloc;

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;

pub mod checksum;
pub mod cli;
pub mod elf;
pub mod failure;
pub mod gbl;
pub mod metadata;
pub mod package;
pub mod startup;
/// Synthetic ELF files and images for the tests.
#[cfg(test)]
mod test_elf;
mod word;
