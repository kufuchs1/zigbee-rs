//! GBL3 records: the writer of plain GBLs and the parser.

use crate::{checksum::crc32, failure::GblError, startup::ApplicationData, word};
use alloc::{format, vec, vec::Vec};
use core::ops::Range;

/// Header record.
pub const TAG_HEADER: u32 = 0x03A6_17EB;
/// Bootloader-upgrade record.
pub const TAG_BOOTLOADER: u32 = 0xF509_09F5;
/// Application record (`ApplicationData_t`).
pub const TAG_APPLICATION: u32 = 0xF40A_0AF4;
/// Metadata record.
pub const TAG_METADATA: u32 = 0xF608_08F6;
/// Program record.
pub const TAG_PROG: u32 = 0xFE01_01FE;
/// LZ4-compressed program record.
pub const TAG_PROG_LZ4: u32 = 0xFD05_05FD;
/// LZMA-compressed program record.
pub const TAG_PROG_LZMA: u32 = 0xFD07_07FD;
/// Erase-and-program record.
pub const TAG_ERASEPROG: u32 = 0xFD03_03FD;
/// End record (CRC-32).
pub const TAG_END: u32 = 0xFC04_04FC;
/// Secure Engine upgrade record.
pub const TAG_SE_UPGRADE: u32 = 0x5EA6_17EB;
/// Version-dependency record.
pub const TAG_VERSION_DEPENDENCY: u32 = 0x76A6_17EB;
/// Encryption header record.
pub const TAG_ENC_HEADER: u32 = 0xFB05_05FB;
/// Encryption init record.
pub const TAG_ENC_INIT: u32 = 0xFA06_06FA;
/// Encrypted data record.
pub const TAG_ENC_GBL_DATA: u32 = 0xF907_07F9;
/// ECDSA P-256 signature record.
pub const TAG_SIGNATURE_ECDSA_P256: u32 = 0xF70A_0AF7;
/// ECDSA P-256 certificate record.
pub const TAG_CERTIFICATE_ECDSA_P256: u32 = 0xF30B_0BF3;

/// GBL format version 3 in the header record.
pub const GBL_VERSION: u32 = 0x0300_0000;
/// Header type bit: AES-CCM encrypted.
pub const GBL_TYPE_ENCRYPTION_AESCCM: u32 = 0x0000_0001;
/// Header type bit: ECDSA signed.
pub const GBL_TYPE_SIGNATURE_ECDSA: u32 = 0x0000_0100;

/// Size of a record's tag and length.
const RECORD_HEADER_LEN: usize = 8;

/// One parsed record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Record {
    /// Its body.
    pub body:   Vec<u8>,
    /// Its offset in the file.
    pub offset: usize,
    /// Its tag.
    pub tag:    u32,
}

/// Summary of a GBL file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Parsed {
    /// The application record.
    pub application:        Option<ApplicationData>,
    /// The end record's CRC.
    pub crc:                u32,
    /// Encryption records or the header's encryption bit.
    pub encrypted:          bool,
    /// The header's type word.
    pub gbl_type:           u32,
    /// The metadata record.
    pub metadata:           Option<Vec<u8>>,
    /// `(address, length)` of every program record.
    pub programs:           Vec<(u32, usize)>,
    /// Every record up to and including the end record.
    pub records:            Vec<Record>,
    /// Signature records or the header's signature bit.
    pub signed:             bool,
    /// A bootloader (`0xF50909F5`) or SE-upgrade (`0x5EA617EB`) record: the
    /// file would replace the bootloader or the Secure Engine firmware.
    pub updates_bootloader: bool,
}

/// Appends the record `tag` with body `body` to `out`.
fn push_record(out: &mut Vec<u8>, tag: u32, body: &[u8]) -> Result<(), GblError> {
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&word::length(body.len())?.to_le_bytes());
    out.extend_from_slice(body);
    Ok(())
}

/// The header record of a plain GBL3.
fn push_header(out: &mut Vec<u8>) -> Result<(), GblError> {
    let mut header = [0_u8; 8];
    if let Some(version) = header.get_mut(..4) {
        version.copy_from_slice(&GBL_VERSION.to_le_bytes());
    }
    push_record(out, TAG_HEADER, &header)
}

/// The end record: its tag, its length and the CRC of everything before.
fn push_end(out: &mut Vec<u8>) {
    out.extend_from_slice(&TAG_END.to_le_bytes());
    out.extend_from_slice(&4_u32.to_le_bytes());
    let crc = crc32(out);
    out.extend_from_slice(&crc.to_le_bytes());
}

/// An erase-and-program record body: the address, then the data.
fn program_body(address: u32, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(data.len().saturating_add(4));
    body.extend_from_slice(&address.to_le_bytes());
    body.extend_from_slice(data);
    body
}

/// A plain GBL3: header, application, erase-and-program of `image` at
/// `address`, the optional metadata, end with CRC (Commander's order), and
/// Commander's `0xFF` padding of the file to a multiple of four bytes.
///
/// # Errors
///
/// A record longer than 4 GiB.
#[inline]
pub fn write(app: &ApplicationData, address: u32, image: &[u8], metadata: Option<&[u8]>) -> Result<Vec<u8>, GblError> {
    let mut out = Vec::with_capacity(image.len().saturating_add(128));
    push_header(&mut out)?;
    push_record(&mut out, TAG_APPLICATION, &app.to_bytes())?;
    push_record(&mut out, TAG_ERASEPROG, &program_body(address, image))?;
    if let Some(record) = metadata {
        push_record(&mut out, TAG_METADATA, record)?;
    }
    push_end(&mut out);
    while !out.len().is_multiple_of(4) {
        out.push(0xFF);
    }
    Ok(out)
}

/// A GBL that erases `erase` and programs nothing else.
///
/// One erase-and-program record of `0xFF` bytes (the shape of Silicon Labs'
/// `nvm3_clear` GBLs) and no application record, so no application-version
/// check applies and the installed application stays. The bootloader erases
/// every page the record covers, so `erase` must be page-aligned (`page`)
/// and lie inside `allowed`.
///
/// # Errors
///
/// An empty or unaligned range, or one that reaches outside `allowed`.
#[inline]
pub fn write_erase(erase: &Range<u32>, page: u32, allowed: &Range<u32>) -> Result<Vec<u8>, GblError> {
    let (from, to) = (erase.start, erase.end);
    if from >= to || page == 0 || !from.is_multiple_of(page) || !to.is_multiple_of(page) {
        return Err(GblError::Layout(format!(
            "erase range {from:#010x}..{to:#010x} is empty or not {page}-byte aligned"
        )));
    }
    if from < allowed.start || to > allowed.end {
        return Err(GblError::Layout(format!(
            "erase range {from:#010x}..{to:#010x} reaches outside {:#010x}..{:#010x}",
            allowed.start, allowed.end
        )));
    }
    let size = usize::try_from(to.abs_diff(from)).map_err(|_error| GblError::Layout("erase range too long".into()))?;
    let mut out = Vec::with_capacity(size.saturating_add(64));
    push_header(&mut out)?;
    push_record(&mut out, TAG_ERASEPROG, &program_body(from, &vec![0xFF; size]))?;
    push_end(&mut out);
    Ok(out)
}

/// The records of `data` up to and including the end record, and the end
/// record's CRC after checking it.
fn records(data: &[u8]) -> Result<(Vec<Record>, u32), GblError> {
    let mut records = Vec::new();
    let mut offset = 0_usize;
    while let (Some(tag), Some(length)) = (word::read(data, offset), word::read(data, offset.saturating_add(4))) {
        let start = offset.checked_add(RECORD_HEADER_LEN).ok_or(GblError::Truncated)?;
        let end = usize::try_from(length).ok().and_then(|size| start.checked_add(size)).ok_or(GblError::Truncated)?;
        let body = data.get(start..end).ok_or(GblError::Truncated)?;
        records.push(Record { body: body.to_vec(), offset, tag });
        offset = end;
        if tag == TAG_END {
            let stored = (body.len() == 4).then(|| word::read(body, 0)).flatten().ok_or(GblError::Truncated)?;
            let computed = crc32(data.get(..start).ok_or(GblError::Truncated)?);
            if stored != computed {
                return Err(GblError::BadCrc { computed, stored });
            }
            return Ok((records, stored));
        }
    }
    Err(GblError::MissingEnd)
}

/// Parses and verifies a GBL3 file: the header, the record chain and the end
/// record's CRC.
///
/// # Errors
///
/// A truncated file, no end record, a CRC mismatch or no GBL3 header.
#[inline]
pub fn parse(data: &[u8]) -> Result<Parsed, GblError> {
    let (records, crc) = records(data)?;
    let header = records.first().filter(|record| record.tag == TAG_HEADER).ok_or(GblError::BadHeader)?;
    let (Some(version), Some(gbl_type)) = (word::read(&header.body, 0), word::read(&header.body, 4)) else {
        return Err(GblError::BadHeader);
    };
    if version & 0xFF00_0000 != GBL_VERSION {
        return Err(GblError::BadHeader);
    }
    let mut parsed = Parsed {
        application: None,
        crc,
        encrypted: gbl_type & GBL_TYPE_ENCRYPTION_AESCCM != 0,
        gbl_type,
        metadata: None,
        programs: Vec::new(),
        records: Vec::new(),
        signed: gbl_type & GBL_TYPE_SIGNATURE_ECDSA != 0,
        updates_bootloader: false,
    };
    for record in &records {
        match record.tag {
            TAG_APPLICATION => parsed.application = ApplicationData::from_bytes(&record.body),
            TAG_PROG | TAG_ERASEPROG | TAG_PROG_LZ4 | TAG_PROG_LZMA => {
                if let Some(address) = word::read(&record.body, 0) {
                    parsed.programs.push((address, record.body.len().saturating_sub(4)));
                }
            },
            TAG_METADATA => parsed.metadata = Some(record.body.clone()),
            TAG_SIGNATURE_ECDSA_P256 | TAG_CERTIFICATE_ECDSA_P256 => parsed.signed = true,
            TAG_ENC_HEADER | TAG_ENC_INIT | TAG_ENC_GBL_DATA => parsed.encrypted = true,
            TAG_BOOTLOADER | TAG_SE_UPGRADE => parsed.updates_bootloader = true,
            _ => {},
        }
    }
    parsed.records = records;
    Ok(parsed)
}

/// The image a plain GBL programs: its uncompressed program records merged
/// at their addresses, gaps `0xFF`. `None` without program records or with
/// compressed ones.
#[inline]
#[must_use = "it only collects the program data"]
pub fn program_image(parsed: &Parsed) -> Option<(u32, Vec<u8>)> {
    let mut chunks = Vec::new();
    for record in &parsed.records {
        match record.tag {
            TAG_PROG | TAG_ERASEPROG => {
                if let (Some(address), Some(data)) = (word::read(&record.body, 0), record.body.get(4..)) {
                    chunks.push((address, data));
                }
            },
            TAG_PROG_LZ4 | TAG_PROG_LZMA => return None,
            _ => {},
        }
    }
    let base = chunks.iter().map(|&(address, _)| address).min()?;
    let end = chunks.iter().map(|&(address, data)| word::end(address, data.len())).max()?;
    let mut image = vec![0xFF_u8; usize::try_from(end.checked_sub(u64::from(base))?).ok()?];
    for (address, data) in chunks {
        let at = word::offset(base, address)?;
        image.get_mut(at..at.checked_add(data.len())?)?.copy_from_slice(data);
    }
    Some((base, image))
}

#[cfg(test)] mod tests;
