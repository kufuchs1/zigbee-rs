//! The flash image of an ELF32 little-endian file, and a word written into
//! it in place.

use crate::{failure::GblError, word};
use alloc::{vec, vec::Vec};
use core::ops::Range;

/// `PT_LOAD`.
const PT_LOAD: u32 = 1;

/// Size of the ELF32 file header.
const HEADER_LEN: usize = 52;

/// Size of an ELF32 program header.
const PROGRAM_HEADER_LEN: usize = 32;

/// A loadable segment with file contents.
#[derive(Debug, Clone, Copy)]
struct Segment {
    /// Where its bytes are in the file.
    file: usize,
    /// How many bytes it loads.
    len:  usize,
    /// Its physical (load) address.
    load: u32,
}

impl Segment {
    /// The end (exclusive) of its load addresses.
    const fn end(self) -> u64 { word::end(self.load, self.len) }
}

/// Every `PT_LOAD` segment of `elf` with file contents.
fn segments(elf: &[u8]) -> Result<Vec<Segment>, GblError> {
    if elf.len() < HEADER_LEN || elf.get(..4) != Some(&b"\x7FELF"[..]) {
        return Err(GblError::Elf("not an ELF file"));
    }
    if elf.get(4..6) != Some(&[1, 1][..]) {
        return Err(GblError::Elf("not ELF32 little endian"));
    }
    let header = |at| word::read(elf, at).ok_or(GblError::Elf("truncated file header"));
    let half = |at| word::read_u16(elf, at).map(usize::from).ok_or(GblError::Elf("truncated file header"));
    let table = usize::try_from(header(28)?).map_err(|_error| GblError::Elf("program headers outside the file"))?;
    let (entry_len, count) = (half(42)?, half(44)?);
    if entry_len < PROGRAM_HEADER_LEN {
        return Err(GblError::Elf("program header entries too short"));
    }
    let mut out = Vec::new();
    for index in 0..count {
        let at = index.checked_mul(entry_len).and_then(|offset| offset.checked_add(table));
        let field = |offset: usize| {
            at.and_then(|start| start.checked_add(offset))
                .and_then(|start| word::read(elf, start))
                .ok_or(GblError::Elf("program header outside the file"))
        };
        let (kind, file_offset, load, file_size) = (field(0)?, field(4)?, field(12)?, field(16)?);
        if kind != PT_LOAD || file_size == 0 {
            continue;
        }
        let file = usize::try_from(file_offset).map_err(|_error| GblError::Elf("segment outside the file"))?;
        let len = usize::try_from(file_size).map_err(|_error| GblError::Elf("segment outside the file"))?;
        if file.checked_add(len).is_none_or(|end| end > elf.len()) {
            return Err(GblError::Elf("segment outside the file"));
        }
        out.push(Segment { file, len, load });
    }
    Ok(out)
}

/// The flash image of `elf`: every `PT_LOAD` segment with file contents whose
/// load address lies in `flash`, merged into one image with the gaps filled
/// with `0xFF`. Returns its base address and its bytes.
///
/// # Errors
///
/// A file that is not ELF32 little endian, a segment that runs past `flash`,
/// overlapping segments, or no segment in `flash`.
#[inline]
pub fn flash_image(elf: &[u8], flash: &Range<u32>) -> Result<(u32, Vec<u8>), GblError> {
    let mut segments: Vec<Segment> =
        segments(elf)?.into_iter().filter(|segment| flash.contains(&segment.load)).collect();
    segments.sort_by_key(|segment| segment.load);
    let (Some(first), Some(end)) = (segments.first(), segments.iter().map(|segment| segment.end()).max()) else {
        return Err(GblError::Elf("no loadable flash segment"));
    };
    if end > u64::from(flash.end) {
        return Err(GblError::Elf("segment runs past the flash range"));
    }
    let base = first.load;
    let size = end.checked_sub(u64::from(base)).and_then(|size| usize::try_from(size).ok());
    let mut image = vec![0xFF_u8; size.ok_or(GblError::Elf("segment runs past the flash range"))?];
    for segment in segments {
        let contents = elf.get(segment.file..).and_then(|rest| rest.get(..segment.len));
        let destination = word::offset(base, segment.load)
            .and_then(|at| image.get_mut(at..at.checked_add(segment.len)?))
            .filter(|bytes| bytes.iter().all(|&byte| byte == 0xFF));
        let (Some(data), Some(target)) = (contents, destination) else {
            return Err(GblError::Elf("overlapping flash segments"));
        };
        target.copy_from_slice(data);
    }
    Ok((base, image))
}

/// Writes `value` little endian at load address `address` of `elf`, inside
/// the file contents of the single `PT_LOAD` segment that loads it.
///
/// # Errors
///
/// A file that is not ELF32 little endian, or no segment (or more than one)
/// that loads the word.
#[inline]
pub fn patch_word(elf: &mut [u8], address: u32, value: u32) -> Result<(), GblError> {
    let word_end = word::end(address, 4);
    let mut holders = segments(elf)?
        .into_iter()
        .filter(|segment| segment.load <= address && word_end <= segment.end())
        .filter_map(|segment| word::offset(segment.load, address)?.checked_add(segment.file));
    let at = holders.next().ok_or(GblError::Elf("no segment loads the word"))?;
    if holders.next().is_some() {
        return Err(GblError::Elf("several segments load the word"));
    }
    word::write(elf, at, value).ok_or(GblError::Elf("segment outside the file"))
}

#[cfg(test)] mod tests;
