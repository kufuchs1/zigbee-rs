//! Generic log-structured NV storage over raw flash.
//!
//! Platform-independent implementation over the standard
//! [`embedded_storage::nor_flash::NorFlash`] interface.
//!
//! # Design
//! Uses 2 flash sectors (pages): one active, one scratch. Items are appended
//! sequentially; the latest entry for each ID wins. When the active page fills,
//! live items are compacted to the scratch page and roles swap.
//!
//! # Item format (4-byte aligned)
//! ```text
//! [magic:2][id:2][len:2][pad:2][data:len][pad to 4B]
//! ```
//!
//! Compacted pages begin with a generation header whose commit word is
//! programmed last. Legacy pages without this header remain readable.

use crate::nv_storage::{NvError, NvItemId, NvStorage};
use embedded_storage::nor_flash::NorFlash;

/// Magic bytes indicating a valid item header.
const ITEM_MAGIC: u16 = 0xA55A;

/// Header size: magic(2) + id(2) + len(2) + pad(2) = 8 bytes.
const HEADER_SIZE: usize = 8;
/// Largest item payload.
const MAX_ITEM_SIZE: usize = 128;
/// Size of the generation header of a compacted page.
const PAGE_HEADER_SIZE: usize = 16;
/// Magic of the generation header.
const PAGE_MAGIC: [u8; 4] = *b"LNV1";
/// Commit word of the generation header, programmed last.
const PAGE_COMMIT: [u8; 4] = *b"CMIT";
/// Offset of the commit word in the generation header.
const PAGE_COMMIT_OFFSET: u32 = 12;

/// What the start of a page holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PageState {
    /// A compacted page with a valid generation header of this generation.
    Committed(u32),
    /// An erased page.
    Empty,
    /// Neither erased, nor a legacy page, nor a valid committed page (an
    /// interrupted compaction).
    Invalid,
    /// A page written before generation headers existed.
    Legacy,
}

/// One item record of the log.
struct Record {
    /// Offset of the item data in the page.
    data: usize,
    /// Offset just past the (aligned) record in the page.
    end:  usize,
    /// The raw item ID.
    id:   u16,
    /// Length of the item data.
    len:  usize,
}

/// Generic log-structured NV storage backed by raw flash.
pub struct LogStructuredNv<F: NorFlash> {
    /// Which page is currently active.
    active_page:  u32,
    /// The flash holding both pages.
    flash:        F,
    /// Generation of the active committed page. Legacy pages use generation 0.
    generation:   u32,
    /// Flash offset of page A.
    page_a:       u32,
    /// Flash offset of page B.
    page_b:       u32,
    /// Current write cursor within the active page.
    write_offset: usize,
}

impl<F: NorFlash> LogStructuredNv<F> {
    /// Append an item to the active page, compacting first when it does
    /// not fit.
    fn append_item(&mut self, id: NvItemId, data: &[u8]) -> Result<(), NvError> {
        if data.len() > MAX_ITEM_SIZE {
            return Err(NvError::BufferTooSmall);
        }
        let total = HEADER_SIZE.saturating_add(align4(data.len()));
        if self.write_offset.checked_add(total).is_none_or(|end| end > F::ERASE_SIZE) {
            self.compact()?;
        }
        self.append_item_to_active(id, data)
    }

    /// Append an item to the active page; [`NvError::Full`] when it does not
    /// fit.
    fn append_item_to_active(&mut self, id: NvItemId, data: &[u8]) -> Result<(), NvError> {
        let total = HEADER_SIZE.saturating_add(align4(data.len()));
        let Some(end) = self.write_offset.checked_add(total).filter(|&end| end <= F::ERASE_SIZE) else {
            return Err(NvError::Full);
        };
        let len = u16::try_from(data.len()).or(Err(NvError::BufferTooSmall))?;
        let mut write_buf = [0xFF_u8; MAX_ITEM_SIZE + HEADER_SIZE];
        let record = write_buf.get_mut(..total).ok_or(NvError::BufferTooSmall)?;
        let (header, item) = record.split_first_chunk_mut::<HEADER_SIZE>().ok_or(NvError::BufferTooSmall)?;
        let [magic_low, magic_high] = ITEM_MAGIC.to_le_bytes();
        let [id_low, id_high] = raw_id(id).to_le_bytes();
        let [len_low, len_high] = len.to_le_bytes();
        *header = [magic_low, magic_high, id_low, id_high, len_low, len_high, 0x00, 0x00];
        item.get_mut(..data.len()).ok_or(NvError::BufferTooSmall)?.copy_from_slice(data);

        let address = flash_address(self.active_page, self.write_offset)?;
        self.flash.write(address, record).or(Err(NvError::HardwareError))?;
        self.write_offset = end;
        Ok(())
    }

    /// Program the generation header of `page`, its commit word last.
    fn commit_page(&mut self, page: u32, generation: u32) -> Result<(), NvError> {
        let mut header = [0xFF_u8; PAGE_HEADER_SIZE];
        header[..4].copy_from_slice(&PAGE_MAGIC);
        header[4..8].copy_from_slice(&generation.to_le_bytes());
        header[8..12].copy_from_slice(&(!generation).to_le_bytes());
        self.flash.write(page, &header[..12]).or(Err(NvError::HardwareError))?;
        // TLSR8258 can only program from SRAM; stage the marker on the stack.
        header[12..].copy_from_slice(&PAGE_COMMIT);
        let commit_address = page.checked_add(PAGE_COMMIT_OFFSET).ok_or(NvError::HardwareError)?;
        self.flash.write(commit_address, &header[12..]).or(Err(NvError::HardwareError))
    }

    /// Erase one page.
    fn erase_page(&mut self, page: u32) -> Result<(), NvError> {
        let end =
            u32::try_from(F::ERASE_SIZE).ok().and_then(|size| page.checked_add(size)).ok_or(NvError::HardwareError)?;
        self.flash.erase(page, end).or(Err(NvError::HardwareError))
    }

    /// Read the latest value of `id` into `buf`; `None` when it is absent
    /// or deleted.
    fn find_latest(&mut self, id: NvItemId, buf: &mut [u8]) -> Result<Option<usize>, NvError> {
        let Some((data_address, len)) = self.find_latest_entry(id)? else {
            return Ok(None);
        };
        if len == 0 {
            return Ok(None);
        }
        if len > MAX_ITEM_SIZE {
            return Err(NvError::Corrupt);
        }
        let target = buf.get_mut(..len).ok_or(NvError::BufferTooSmall)?;

        let mut data = [0_u8; MAX_ITEM_SIZE];
        let staged = data.get_mut(..align4(len)).ok_or(NvError::Corrupt)?;
        self.read_flash(data_address, staged)?;
        target.copy_from_slice(staged.get(..len).ok_or(NvError::Corrupt)?);
        Ok(Some(len))
    }

    /// Flash address and length of the latest record of `id` in the active
    /// page.
    fn find_latest_entry(&mut self, id: NvItemId) -> Result<Option<(u32, usize)>, NvError> {
        let page = self.active_page;
        let mut offset = self.page_data_start(page)?;
        let mut found = None;

        while let Some(record) = self.record_at(page, offset)? {
            if record.id == raw_id(id) {
                found = Some((flash_address(page, record.data)?, record.len));
            }
            offset = record.end;
        }

        Ok(found)
    }

    /// Offset just past the last record of `page`.
    fn find_write_offset(&mut self, page: u32) -> Result<usize, NvError> {
        let mut offset = self.page_data_start(page)?;
        while let Some(record) = self.record_at(page, offset)? {
            offset = record.end;
        }
        Ok(offset)
    }

    /// Choose the active page and find its write cursor.
    fn init(&mut self) -> Result<(), NvError> {
        let a_state = self.page_state(self.page_a)?;
        let b_state = self.page_state(self.page_b)?;

        match (Self::valid_generation(a_state), Self::valid_generation(b_state)) {
            (Some(a_generation), Some(b_generation)) => {
                if Self::is_newer_generation(b_generation, a_generation) {
                    self.active_page = self.page_b;
                    self.generation = b_generation;
                    self.erase_page(self.page_a)?;
                } else {
                    self.active_page = self.page_a;
                    self.generation = a_generation;
                    self.erase_page(self.page_b)?;
                }
            },
            (Some(a_generation), None) => {
                self.active_page = self.page_a;
                self.generation = a_generation;
                if b_state == PageState::Invalid {
                    self.erase_page(self.page_b)?;
                }
            },
            (None, Some(b_generation)) => {
                self.active_page = self.page_b;
                self.generation = b_generation;
                if a_state == PageState::Invalid {
                    self.erase_page(self.page_a)?;
                }
            },
            (None, None) if a_state == PageState::Empty && b_state == PageState::Empty => {
                self.active_page = self.page_a;
                self.generation = 0;
            },
            (None, None) => return Err(NvError::Corrupt),
        }

        self.write_offset = self.find_write_offset(self.active_page)?;

        log::debug!("[LogNV] Active=0x{:05X}, offset={}", self.active_page, self.write_offset);
        Ok(())
    }

    /// Whether `candidate` is a later generation than `current` (serial
    /// number arithmetic).
    const fn is_newer_generation(candidate: u32, current: u32) -> bool {
        candidate != current && candidate.wrapping_sub(current) < 0x8000_0000
    }

    /// Create and initialize log-structured NV storage.
    ///
    /// `page_a` and `page_b` are flash offsets for the two NV sectors.
    ///
    /// # Errors
    ///
    /// [`NvError::HardwareError`] for a flash geometry or page layout the log
    /// cannot use, or a flash failure; [`NvError::Corrupt`] when neither page
    /// holds a usable log.
    #[inline]
    pub fn new(flash: F, page_a: u32, page_b: u32) -> Result<Self, NvError> {
        let (Ok(start_a), Ok(start_b)) = (usize::try_from(page_a), usize::try_from(page_b)) else {
            return Err(NvError::HardwareError);
        };
        if F::READ_SIZE == 0
            || F::WRITE_SIZE == 0
            || F::ERASE_SIZE == 0
            || !HEADER_SIZE.is_multiple_of(F::READ_SIZE)
            || !HEADER_SIZE.is_multiple_of(F::WRITE_SIZE)
            || !PAGE_HEADER_SIZE.is_multiple_of(F::READ_SIZE)
            || !PAGE_HEADER_SIZE.is_multiple_of(F::WRITE_SIZE)
            || !4_usize.is_multiple_of(F::READ_SIZE)
            || !4_usize.is_multiple_of(F::WRITE_SIZE)
            || page_a == page_b
            || !start_a.is_multiple_of(F::ERASE_SIZE)
            || !start_b.is_multiple_of(F::ERASE_SIZE)
            || [start_a, start_b]
                .iter()
                .any(|start| start.checked_add(F::ERASE_SIZE).is_none_or(|end| end > flash.capacity()))
        {
            return Err(NvError::HardwareError);
        }
        let mut storage = Self { active_page: page_a, flash, generation: 0, page_a, page_b, write_offset: 0 };
        storage.init()?;
        Ok(storage)
    }

    /// Offset of the first record of `page`.
    fn page_data_start(&mut self, page: u32) -> Result<usize, NvError> {
        match self.page_state(page)? {
            PageState::Committed(_) => Ok(PAGE_HEADER_SIZE),
            PageState::Empty | PageState::Legacy => Ok(0),
            PageState::Invalid => Err(NvError::Corrupt),
        }
    }

    /// What the start of `page` holds.
    fn page_state(&mut self, page: u32) -> Result<PageState, NvError> {
        let mut header = [0_u8; PAGE_HEADER_SIZE];
        self.read_flash(page, &mut header)?;
        if header.iter().all(|byte| *byte == 0xFF) {
            return Ok(PageState::Empty);
        }
        if header[..4] == PAGE_MAGIC && header[12..] == PAGE_COMMIT {
            let generation = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            let inverse = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
            return Ok(if generation ^ inverse == u32::MAX {
                PageState::Committed(generation)
            } else {
                PageState::Invalid
            });
        }
        if u16::from_le_bytes([header[0], header[1]]) == ITEM_MAGIC {
            return Ok(PageState::Legacy);
        }
        Ok(PageState::Invalid)
    }

    /// Read flash, mapping its error.
    fn read_flash(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), NvError> {
        self.flash.read(offset, bytes).or(Err(NvError::HardwareError))
    }

    /// The record at `offset` of `page`; `None` at the end of the log.
    /// [`NvError::Corrupt`] when the record runs past the page.
    fn record_at(&mut self, page: u32, offset: usize) -> Result<Option<Record>, NvError> {
        let Some(data) = offset.checked_add(HEADER_SIZE).filter(|&data| data <= F::ERASE_SIZE) else {
            return Ok(None);
        };
        let mut header = [0_u8; HEADER_SIZE];
        self.read_flash(flash_address(page, offset)?, &mut header)?;
        let [magic_low, magic_high, id_low, id_high, len_low, len_high, _, _] = header;
        if u16::from_le_bytes([magic_low, magic_high]) != ITEM_MAGIC {
            return Ok(None);
        }
        let len = usize::from(u16::from_le_bytes([len_low, len_high]));
        let end = data.checked_add(align4(len)).filter(|&end| end <= F::ERASE_SIZE).ok_or(NvError::Corrupt)?;
        Ok(Some(Record { data, end, id: u16::from_le_bytes([id_low, id_high]), len }))
    }

    /// The page that is not active.
    const fn scratch_page(&self) -> u32 { if self.active_page == self.page_a { self.page_b } else { self.page_a } }

    /// The generation of a page that holds a usable log.
    const fn valid_generation(state: PageState) -> Option<u32> {
        match state {
            PageState::Legacy => Some(0),
            PageState::Committed(generation) => Some(generation),
            PageState::Empty | PageState::Invalid => None,
        }
    }
}

impl<F: NorFlash> NvStorage for LogStructuredNv<F> {
    #[inline]
    fn compact(&mut self) -> Result<(), NvError> {
        let scratch = self.scratch_page();
        self.erase_page(scratch)?;

        // Collect unique item IDs
        let mut seen_ids: heapless::Vec<u16, 32> = heapless::Vec::new();
        let mut offset = self.page_data_start(self.active_page)?;
        while let Some(record) = self.record_at(self.active_page, offset)? {
            if !seen_ids.contains(&record.id) {
                seen_ids.push(record.id).or(Err(NvError::Full))?;
            }
            offset = record.end;
        }

        // Copy latest of each item to scratch
        let old_active = self.active_page;
        let old_write_offset = self.write_offset;
        let old_generation = self.generation;
        // Generation 0 is the legacy page's.
        let next_generation = old_generation.wrapping_add(1).max(1);
        self.active_page = scratch;
        self.write_offset = PAGE_HEADER_SIZE;

        let mut data_buf = [0_u8; MAX_ITEM_SIZE];
        let copy_result = (|| {
            for &item_id in &seen_ids {
                self.active_page = old_active;
                if let Some(nv_id) = raw_to_nv_item_id(item_id)
                    && let Some(len) = self.find_latest(nv_id, &mut data_buf)?
                {
                    self.active_page = scratch;
                    self.append_item_to_active(nv_id, data_buf.get(..len).ok_or(NvError::Corrupt)?)?;
                    continue;
                }
                self.active_page = scratch;
            }
            Ok(())
        })();
        if let Err(error) = copy_result {
            self.active_page = old_active;
            self.write_offset = old_write_offset;
            self.generation = old_generation;
            return Err(error);
        }

        self.active_page = scratch;
        let scratch_write_offset = self.write_offset;
        if let Err(error) = self.commit_page(scratch, next_generation) {
            self.active_page = old_active;
            self.write_offset = old_write_offset;
            self.generation = old_generation;
            return Err(error);
        }
        self.generation = next_generation;
        if let Err(error) = self.erase_page(old_active) {
            self.active_page = scratch;
            self.write_offset = scratch_write_offset;
            return Err(error);
        }

        log::debug!("[LogNV] Compacted: {} items, offset={}", seen_ids.len(), self.write_offset);

        Ok(())
    }

    #[inline]
    fn delete(&mut self, id: NvItemId) -> Result<(), NvError> { self.append_item(id, &[]) }

    #[inline]
    fn exists(&mut self, id: NvItemId) -> Result<bool, NvError> {
        let mut buf = [0_u8; MAX_ITEM_SIZE];
        Ok(self.find_latest(id, &mut buf)?.is_some())
    }

    #[inline]
    fn item_length(&mut self, id: NvItemId) -> Result<usize, NvError> {
        self.find_latest_entry(id)?.and_then(|(_, len)| (len != 0).then_some(len)).ok_or(NvError::NotFound)
    }

    #[inline]
    fn read(&mut self, id: NvItemId, buf: &mut [u8]) -> Result<usize, NvError> {
        self.find_latest(id, buf)?.ok_or(NvError::NotFound)
    }

    #[inline]
    fn write(&mut self, id: NvItemId, data: &[u8]) -> Result<(), NvError> { self.append_item(id, data) }
}

/// `n` rounded up to the 4-byte record alignment.
const fn align4(n: usize) -> usize { n.next_multiple_of(4) }

/// The flash address of `offset` in `page`.
const fn flash_address(page: u32, offset: usize) -> Result<u32, NvError> {
    u32::try_from(offset).ok().and_then(const |offset_u32| page.checked_add(offset_u32)).ok_or(NvError::HardwareError)
}

/// The raw value of `id`, as stored in a record header.
const fn raw_id(id: NvItemId) -> u16 { u16::from(id) }

/// The item ID of a raw record ID; IDs from 0x0200 up are
/// [`NvItemId::AppCustomBase`].
const fn raw_to_nv_item_id(raw: u16) -> Option<NvItemId> {
    match raw {
        0x0001 => Some(NvItemId::NwkPanId),
        0x0002 => Some(NvItemId::NwkChannel),
        0x0003 => Some(NvItemId::NwkShortAddress),
        0x0004 => Some(NvItemId::NwkExtendedPanId),
        0x0005 => Some(NvItemId::NwkIeeeAddress),
        0x0006 => Some(NvItemId::NwkKey),
        0x0007 => Some(NvItemId::NwkKeySeqNum),
        0x0008 => Some(NvItemId::NwkFrameCounter),
        0x0009 => Some(NvItemId::NwkDepth),
        0x000A => Some(NvItemId::NwkParentAddress),
        0x000B => Some(NvItemId::NwkUpdateId),
        0x0020 => Some(NvItemId::ApsTrustCenterAddress),
        0x0021 => Some(NvItemId::ApsLinkKey),
        0x0022 => Some(NvItemId::ApsBindingTable),
        0x0023 => Some(NvItemId::ApsGroupTable),
        0x0040 => Some(NvItemId::BdbNodeIsOnNetwork),
        0x0041 => Some(NvItemId::BdbCommissioningMode),
        0x0042 => Some(NvItemId::BdbPrimaryChannelSet),
        0x0043 => Some(NvItemId::BdbSecondaryChannelSet),
        0x0044 => Some(NvItemId::BdbCommissioningGroupId),
        0x0100 => Some(NvItemId::AppEndpoint1),
        0x0101 => Some(NvItemId::AppEndpoint2),
        0x0102 => Some(NvItemId::AppEndpoint3),
        _ if raw >= 0x0200 => Some(NvItemId::AppCustomBase),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ops::Range;
    use embedded_storage::nor_flash::{ErrorType, NorFlashErrorKind, ReadNorFlash};

    /// Sector size of the mock flash.
    const SECTOR_SIZE: usize = 256;
    /// Flash offset of the second sector (one [`SECTOR_SIZE`] in).
    const SECOND_PAGE: u32 = 256;

    /// Two sectors of RAM-backed NOR flash with injectable failures.
    struct MockFlash {
        /// The flash contents.
        data:        [u8; SECTOR_SIZE * 2],
        /// Fail every erase.
        fail_erases: bool,
        /// Fail every read.
        fail_reads:  bool,
        /// Fail every write.
        fail_writes: bool,
    }

    impl MockFlash {
        /// Erased flash that does not fail.
        fn new() -> Self {
            Self { data: [0xFF; SECTOR_SIZE * 2], fail_erases: false, fail_reads: false, fail_writes: false }
        }

        /// The byte range of `length` bytes at `offset`.
        fn range(&self, offset: u32, length: usize) -> Result<Range<usize>, NorFlashErrorKind> {
            let start = usize::try_from(offset).or(Err(NorFlashErrorKind::OutOfBounds))?;
            let end = start
                .checked_add(length)
                .filter(|end| *end <= self.data.len())
                .ok_or(NorFlashErrorKind::OutOfBounds)?;
            Ok(start..end)
        }
    }

    impl ErrorType for MockFlash {
        type Error = NorFlashErrorKind;
    }

    impl ReadNorFlash for MockFlash {
        const READ_SIZE: usize = 4;

        fn capacity(&self) -> usize { self.data.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            if self.fail_reads {
                return Err(NorFlashErrorKind::Other);
            }
            let range = self.range(offset, bytes.len())?;
            if !range.start.is_multiple_of(Self::READ_SIZE) || !bytes.len().is_multiple_of(Self::READ_SIZE) {
                return Err(NorFlashErrorKind::NotAligned);
            }
            bytes.copy_from_slice(self.data.get(range).ok_or(NorFlashErrorKind::OutOfBounds)?);
            Ok(())
        }
    }

    impl NorFlash for MockFlash {
        const ERASE_SIZE: usize = SECTOR_SIZE;
        const WRITE_SIZE: usize = 1;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            if self.fail_erases {
                return Err(NorFlashErrorKind::Other);
            }
            let length = to
                .checked_sub(from)
                .and_then(|length| usize::try_from(length).ok())
                .ok_or(NorFlashErrorKind::OutOfBounds)?;
            let range = self.range(from, length)?;
            if !range.start.is_multiple_of(SECTOR_SIZE) || !range.end.is_multiple_of(SECTOR_SIZE) {
                return Err(NorFlashErrorKind::NotAligned);
            }
            self.data.get_mut(range).ok_or(NorFlashErrorKind::OutOfBounds)?.fill(0xFF);
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            if self.fail_writes {
                return Err(NorFlashErrorKind::Other);
            }
            let range = self.range(offset, bytes.len())?;
            let target = self.data.get_mut(range).ok_or(NorFlashErrorKind::OutOfBounds)?;
            for (old, new) in target.iter_mut().zip(bytes) {
                if (*old & *new) != *new {
                    return Err(NorFlashErrorKind::Other);
                }
                *old &= *new;
            }
            Ok(())
        }
    }

    #[test]
    fn item_ids_keep_their_record_ids() {
        assert_eq!(raw_id(NvItemId::NwkPanId), 0x0001);
        assert_eq!(raw_id(NvItemId::NwkUpdateId), 0x000B);
        assert_eq!(raw_id(NvItemId::ApsTrustCenterAddress), 0x0020);
        assert_eq!(raw_id(NvItemId::BdbCommissioningGroupId), 0x0044);
        assert_eq!(raw_id(NvItemId::AppEndpoint1), 0x0100);
        assert_eq!(raw_id(NvItemId::AppCustomBase), 0x0200);
    }

    #[test]
    fn latest_value_and_delete_round_trip() {
        let mut nv = assert_ok!(LogStructuredNv::new(MockFlash::new(), 0, SECOND_PAGE));
        assert_eq!(nv.write(NvItemId::NwkChannel, &[15]), Ok(()));
        assert_eq!(nv.write(NvItemId::NwkChannel, &[20]), Ok(()));

        let mut channel = [0_u8; 1];
        assert_eq!(nv.read(NvItemId::NwkChannel, &mut channel), Ok(1));
        assert_eq!(channel, [20]);
        assert_eq!(nv.exists(NvItemId::NwkChannel), Ok(true));

        assert_eq!(nv.delete(NvItemId::NwkChannel), Ok(()));
        assert_eq!(nv.read(NvItemId::NwkChannel, &mut channel), Err(NvError::NotFound));
        assert_eq!(nv.exists(NvItemId::NwkChannel), Ok(false));
    }

    #[test]
    fn compaction_preserves_latest_values() {
        let mut nv = assert_ok!(LogStructuredNv::new(MockFlash::new(), 0, SECOND_PAGE));
        for value in 0..24_u8 {
            assert_eq!(nv.write(NvItemId::NwkChannel, &[value]), Ok(()));
        }

        let mut channel = [0_u8; 1];
        assert_eq!(nv.read(NvItemId::NwkChannel, &mut channel), Ok(1));
        assert_eq!(channel, [23]);
    }

    #[test]
    fn historical_large_value_does_not_block_small_replacement() {
        let mut nv = assert_ok!(LogStructuredNv::new(MockFlash::new(), 0, SECOND_PAGE));
        assert_eq!(nv.write(NvItemId::ApsBindingTable, &[0xAA; MAX_ITEM_SIZE]), Ok(()));
        assert_eq!(nv.write(NvItemId::ApsBindingTable, &[0x42]), Ok(()));

        let mut value = [0_u8; 1];
        assert_eq!(nv.read(NvItemId::ApsBindingTable, &mut value), Ok(1));
        assert_eq!(value, [0x42]);
    }

    #[test]
    fn incomplete_compaction_page_is_ignored_after_restart() {
        let mut nv = assert_ok!(LogStructuredNv::new(MockFlash::new(), 0, SECOND_PAGE));
        assert_eq!(nv.write(NvItemId::NwkChannel, &[20]), Ok(()));
        assert_eq!(nv.compact(), Ok(()));
        assert_eq!(nv.active_page, SECOND_PAGE);

        let mut flash = nv.flash;
        flash.data[..4].copy_from_slice(&PAGE_MAGIC);
        flash.data[4..6].copy_from_slice(b"CM");
        flash.data[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + 2].copy_from_slice(&ITEM_MAGIC.to_le_bytes());

        let mut restored = assert_ok!(LogStructuredNv::new(flash, 0, SECOND_PAGE));
        assert_eq!(restored.active_page, SECOND_PAGE);
        let mut channel = [0_u8; 1];
        assert_eq!(restored.read(NvItemId::NwkChannel, &mut channel), Ok(1));
        assert_eq!(channel, [20]);
    }

    #[test]
    fn committed_generation_wins_over_unerased_legacy_page() {
        let mut nv = assert_ok!(LogStructuredNv::new(MockFlash::new(), 0, SECOND_PAGE));
        assert_eq!(nv.write(NvItemId::NwkChannel, &[20]), Ok(()));
        let mut legacy_page = [0_u8; SECTOR_SIZE];
        legacy_page.copy_from_slice(&nv.flash.data[..SECTOR_SIZE]);

        assert_eq!(nv.compact(), Ok(()));
        nv.flash.data[..SECTOR_SIZE].copy_from_slice(&legacy_page);

        let mut restored = assert_ok!(LogStructuredNv::new(nv.flash, 0, SECOND_PAGE));
        assert_eq!(restored.active_page, SECOND_PAGE);
        let mut channel = [0_u8; 1];
        assert_eq!(restored.read(NvItemId::NwkChannel, &mut channel), Ok(1));
        assert_eq!(channel, [20]);
    }

    #[test]
    fn compaction_that_cannot_fit_header_preserves_source_page() {
        let mut nv = assert_ok!(LogStructuredNv::new(MockFlash::new(), 0, SECOND_PAGE));
        assert_eq!(nv.write(NvItemId::ApsBindingTable, &[0xAA; 128]), Ok(()));
        assert_eq!(nv.write(NvItemId::ApsGroupTable, &[0x55; 100]), Ok(()));
        assert_eq!(nv.write(NvItemId::NwkChannel, &[20]), Ok(()));

        assert_eq!(nv.write(NvItemId::NwkPanId, &[0x34, 0x12]), Err(NvError::Full));
        let mut binding = [0_u8; 128];
        let mut group = [0_u8; 100];
        assert_eq!(nv.read(NvItemId::ApsBindingTable, &mut binding), Ok(128));
        assert_eq!(nv.read(NvItemId::ApsGroupTable, &mut group), Ok(100));
        assert_eq!(binding, [0xAA; 128]);
        assert_eq!(group, [0x55; 100]);
    }

    #[test]
    fn hardware_read_errors_are_reported() {
        let mut nv = assert_ok!(LogStructuredNv::new(MockFlash::new(), 0, SECOND_PAGE));
        nv.flash.fail_reads = true;
        let mut value = [0_u8; 1];
        assert_eq!(nv.read(NvItemId::NwkChannel, &mut value), Err(NvError::HardwareError));
    }

    #[test]
    fn invalid_layout_and_mutation_errors_are_reported() {
        assert!(matches!(LogStructuredNv::new(MockFlash::new(), 0, 0), Err(NvError::HardwareError)));

        let mut write_flash = MockFlash::new();
        write_flash.fail_writes = true;
        let mut write_nv = assert_ok!(LogStructuredNv::new(write_flash, 0, SECOND_PAGE));
        assert_eq!(write_nv.write(NvItemId::NwkChannel, &[15]), Err(NvError::HardwareError));

        let mut erase_flash = MockFlash::new();
        erase_flash.fail_erases = true;
        let mut erase_nv = assert_ok!(LogStructuredNv::new(erase_flash, 0, SECOND_PAGE));
        assert_eq!(erase_nv.compact(), Err(NvError::HardwareError));
    }

    #[test]
    fn hw03_page_commit_marker_is_not_programmed_from_static_constant() {
        use crate::flash_source_guard::StaticSourceGuard;
        static FORBIDDEN: [&[u8]; 1] = [&PAGE_COMMIT];
        let mut nv =
            assert_ok!(LogStructuredNv::new(StaticSourceGuard::new(MockFlash::new(), &FORBIDDEN), 0, SECOND_PAGE));
        assert_eq!(nv.write(NvItemId::NwkChannel, &[20]), Ok(()));
        assert_eq!(nv.compact(), Ok(()));
        assert_eq!(nv.flash.rejected, 0);
        let mut channel = [0_u8; 1];
        assert_eq!(nv.read(NvItemId::NwkChannel, &mut channel), Ok(1));
        assert_eq!(channel, [20]);
    }
}
