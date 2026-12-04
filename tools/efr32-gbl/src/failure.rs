//! What can be wrong with an image or a GBL.

use alloc::string::String;
use core::fmt;

/// Why an image or a GBL was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GblError {
    /// More than one `ApplicationProperties_t` magic in the image.
    AmbiguousAppProperties,
    /// The end record's CRC does not match the file.
    BadCrc {
        /// The CRC of the bytes before it.
        computed: u32,
        /// The CRC the end record holds.
        stored:   u32,
    },
    /// The file does not start with a GBL3 header.
    BadHeader,
    /// The vector table of the image cannot start.
    BadVectorTable(&'static str),
    /// The CRC-32 slot of an application with `APPLICATION_SIGNATURE_CRC32`
    /// is not where the CRC can go.
    CrcSlot(String),
    /// The ELF file cannot be read.
    Elf(&'static str),
    /// The resident bootloader would not start the image.
    GeckoBoot(String),
    /// The image or the range is outside where it may go.
    Layout(String),
    /// No end record.
    MissingEnd,
    /// No `ApplicationProperties_t` magic in the image.
    NoAppProperties,
    /// A record runs past the end of the file.
    Truncated,
    /// Vector word 13 points somewhere else than the properties.
    Word13Conflict {
        /// The address of the properties.
        expected: u32,
        /// What the word holds.
        found:    u32,
    },
}

impl fmt::Display for GblError {
    #[inline]
    #[expect(
        clippy::pattern_type_mismatch,
        reason = "`ref_patterns` rejects the explicit `Self::GeckoBoot(what)` under `match *self`, so the \
                  texts borrow through the default binding mode"
    )]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AmbiguousAppProperties => f.write_str("more than one ApplicationProperties_t magic in the image"),
            Self::BadCrc { computed, stored } => {
                write!(f, "CRC mismatch: stored {stored:#010x}, computed {computed:#010x}")
            },
            Self::BadHeader => f.write_str("not a GBL3 file (bad header tag or version)"),
            Self::BadVectorTable(what) => write!(f, "vector table: {what}"),
            Self::CrcSlot(what) => write!(f, "CRC-32 signature: {what}"),
            Self::Elf(what) => write!(f, "ELF: {what}"),
            Self::GeckoBoot(what) => write!(f, "Gecko bootloader check: {what}"),
            Self::Layout(what) => write!(f, "layout: {what}"),
            Self::MissingEnd => f.write_str("no end record"),
            Self::NoAppProperties => f.write_str("no ApplicationProperties_t magic in the image"),
            Self::Truncated => f.write_str("truncated GBL"),
            Self::Word13Conflict { expected, found } => {
                write!(f, "vector word 13 is {found:#010x}, not 0 or the properties address {expected:#010x}")
            },
        }
    }
}
