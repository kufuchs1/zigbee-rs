//! Firmware writer abstraction for OTA upgrades.
//!
//! Each platform implements `FirmwareWriter` for its specific flash hardware.
//! The OTA engine calls these methods to write downloaded firmware blocks.

/// Largest slot a [`MockFirmwareWriter`] simulates (64 KiB): a larger
/// requested slot is clamped to it. Small enough that constructing the mock
/// stays well inside a host thread's stack in unoptimized builds.
#[cfg(any(test, feature = "ota"))]
pub const MOCK_SLOT_CAPACITY: usize = 64 * 1024;

/// Errors from firmware write operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FirmwareError {
    /// Activation failed (e.g., boot flag not set).
    ActivateFailed,
    /// Flash erase failed.
    EraseFailed,
    /// Hardware error.
    HardwareError,
    /// The firmware slot is not large enough for the image.
    ImageTooLarge,
    /// Offset is out of range for the firmware slot.
    OutOfRange,
    /// Verification failed (hash mismatch or size mismatch).
    VerifyFailed,
    /// Flash write failed.
    WriteFailed,
}

/// Download progress a writer can keep across a reset, so an interrupted OTA
/// download continues where the staged data ends (see
/// [`FirmwareWriter::checkpoint`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResumeRecord {
    /// Offered image's file version (Query Next Image Response).
    pub file_version:      u32,
    /// Upgrade Image payload length.
    pub firmware_size:     u32,
    /// Total OTA file size.
    pub image_size:        u32,
    /// Offered image's type (Query Next Image Response).
    pub image_type:        u16,
    /// Offered image's manufacturer code (Query Next Image Response).
    pub manufacturer_code: u16,
    /// OTA file offset of the Upgrade Image payload.
    pub payload_start:     u32,
    /// Payload bytes durably staged from slot offset 0.
    pub staged:            u32,
}

/// Platform-independent firmware writer for OTA upgrades.
///
/// # Platform implementations
/// - **nRF52840**: Secondary flash bank via NVMC
/// - **ESP32**: OTA partition via esp-storage
/// - **BL702**: XIP flash via bl702-pac
/// - **Mock**: RAM buffer for host testing
pub trait FirmwareWriter {
    /// Abort an in-progress update and revert to the current image.
    ///
    /// The staged data is discarded; a writer may also invalidate it in flash
    /// so a bootloader fallback cannot start it. The OTA engine does not call
    /// this when it only suspends a transfer to resume it later.
    ///
    /// # Errors
    ///
    /// A [`FirmwareError`] if the slot could not be reverted.
    fn abort(&mut self) -> Result<(), FirmwareError>;

    /// Mark the new image as pending activation.
    ///
    /// On next reboot, the bootloader will swap to the new image.
    ///
    /// # Errors
    ///
    /// [`FirmwareError::ActivateFailed`] (or another [`FirmwareError`]) if
    /// the image could not be marked for activation.
    fn activate(&mut self) -> Result<(), FirmwareError>;

    /// Record download progress so that [`resume`](Self::resume) can
    /// continue it after a reset. Called each time `record.staged` crosses a
    /// multiple of [`checkpoint_interval`](Self::checkpoint_interval), with a
    /// growing value for one staged image (since the last
    /// [`erase_slot`](Self::erase_slot)). Returns whether the progress was
    /// recorded; the default records nothing.
    ///
    /// The record must live with the staged data: erasing or aborting the
    /// slot, and installing the image, must also drop it.
    #[inline]
    fn checkpoint(&mut self, _record: &ResumeRecord) -> bool { false }

    /// Staged payload bytes between progress checkpoints kept across a
    /// reset; `0` (the default) keeps no progress, and a reset then restarts
    /// the download at offset 0. The product selects the interval when it
    /// builds the writer; each checkpoint costs the writer one small flash
    /// write, so it bounds wear (never one write per block).
    #[inline]
    fn checkpoint_interval(&self) -> u32 { 0 }

    /// Confirm that the running image works, so a bootloader with trial
    /// boots keeps it instead of treating it as failed. Called by the
    /// application once it has end-to-end proof (for example an
    /// acknowledged report after joining). Idempotent; the default, for
    /// bootloaders without a trial, does nothing.
    ///
    /// # Errors
    ///
    /// A [`FirmwareError`] if the bootloader could not record the
    /// confirmation.
    #[inline]
    fn confirm_image(&mut self) -> Result<(), FirmwareError> { Ok(()) }

    /// Erase the firmware update slot, preparing it for writes.
    ///
    /// # Errors
    ///
    /// [`FirmwareError::EraseFailed`] (or another [`FirmwareError`]) if the
    /// slot could not be erased.
    fn erase_slot(&mut self) -> Result<(), FirmwareError>;

    /// The download recorded by [`checkpoint`](Self::checkpoint), if the
    /// slot still holds it. On `Some`, the writer is positioned to continue
    /// with `write_block(record.staged, ..)`; `staged` may be lower than the
    /// last checkpoint (for example rounded down to an erase sector) and is
    /// never 0. Called once at start-up, before any other write.
    #[inline]
    fn resume(&mut self) -> Option<ResumeRecord> { None }

    /// Return the maximum image size this slot can hold.
    fn slot_size(&self) -> u32;

    /// Verify the written image integrity.
    ///
    /// Checks that `expected_size` bytes were written. If `expected_hash` is
    /// provided, verifies the image hash matches.
    ///
    /// # Errors
    ///
    /// [`FirmwareError::VerifyFailed`] (or another [`FirmwareError`]) if the
    /// staged image does not match.
    fn verify(&mut self, expected_size: u32, expected_hash: Option<&[u8]>) -> Result<(), FirmwareError>;

    /// Write a block of data at the given offset within the update slot.
    ///
    /// Blocks must be written sequentially (offset = 0, then offset = len1,
    /// etc.) but the OTA engine handles the sequencing.
    ///
    /// # Errors
    ///
    /// [`FirmwareError::OutOfRange`] if the block does not fit the slot, or
    /// [`FirmwareError::WriteFailed`] (or another [`FirmwareError`]) if it
    /// could not be written.
    fn write_block(&mut self, offset: u32, data: &[u8]) -> Result<(), FirmwareError>;
}

/// Mock firmware writer for host testing — stores data in a RAM buffer.
#[cfg(any(test, feature = "ota"))]
#[expect(
    clippy::module_name_repetitions,
    reason = "the OTA tests of zigbee-tests (tests/src/ota_tests.rs) name `firmware_writer::MockFirmwareWriter`"
)]
pub struct MockFirmwareWriter {
    /// Whether the image has been activated.
    activated:        bool,
    /// RAM buffer simulating flash.
    buffer:           heapless::Vec<u8, MOCK_SLOT_CAPACITY>,
    /// Last recorded progress.
    checkpoint:       Option<ResumeRecord>,
    /// Checkpoint interval; `0` keeps no progress. Checkpoints survive a
    /// manager rebuild, as on flash.
    checkpoint_every: u32,
    /// Checkpoints recorded since creation.
    checkpoints:      u32,
    /// Whether the slot has been erased.
    erased:           bool,
    /// Maximum slot size.
    max_size:         u32,
    /// Number of bytes written so far.
    written:          u32,
}

#[cfg(any(test, feature = "ota"))]
impl MockFirmwareWriter {
    /// Total bytes written.
    #[inline]
    #[must_use = "the byte count is only read"]
    pub const fn bytes_written(&self) -> u32 { self.written }

    /// Checkpoints recorded since creation.
    #[inline]
    #[must_use = "the checkpoint count is only read"]
    pub const fn checkpoint_count(&self) -> u32 { self.checkpoints }

    /// Get the written data (for verification in tests).
    #[inline]
    #[must_use = "the staged data is only read"]
    pub fn data(&self) -> &[u8] { &self.buffer }

    /// Check if the image was activated.
    #[inline]
    #[must_use = "the activation flag is only read"]
    pub const fn is_activated(&self) -> bool { self.activated }

    /// Last recorded progress.
    #[inline]
    #[must_use = "the checkpoint is only read"]
    pub const fn last_checkpoint(&self) -> Option<ResumeRecord> { self.checkpoint }

    /// Create a new mock writer with the given slot size.
    #[inline]
    #[must_use = "the writer does nothing until it is used"]
    pub fn new(slot_size: u32) -> Self {
        Self {
            activated:        false,
            buffer:           heapless::Vec::new(),
            checkpoint:       None,
            checkpoint_every: 0,
            checkpoints:      0,
            erased:           false,
            max_size:         slot_size.min(u32::try_from(MOCK_SLOT_CAPACITY).unwrap_or(u32::MAX)),
            written:          0,
        }
    }

    /// A mock writer that keeps download progress every `checkpoint_every`
    /// staged bytes for [`FirmwareWriter::resume`].
    #[inline]
    #[must_use = "the writer does nothing until it is used"]
    pub fn with_resume(slot_size: u32, checkpoint_every: u32) -> Self {
        Self { checkpoint_every, ..Self::new(slot_size) }
    }
}

#[cfg(any(test, feature = "ota"))]
impl FirmwareWriter for MockFirmwareWriter {
    #[inline]
    fn abort(&mut self) -> Result<(), FirmwareError> {
        self.buffer.clear();
        self.written = 0;
        self.erased = false;
        self.activated = false;
        self.checkpoint = None;
        log::info!("[MockFW] OTA aborted");
        Ok(())
    }

    #[inline]
    fn activate(&mut self) -> Result<(), FirmwareError> {
        self.activated = true;
        log::info!("[MockFW] Image activated, reboot to apply");
        Ok(())
    }

    #[inline]
    fn checkpoint(&mut self, record: &ResumeRecord) -> bool {
        if self.checkpoint_every == 0 || !self.erased || record.staged > self.written {
            return false;
        }
        self.checkpoint = Some(*record);
        self.checkpoints = self.checkpoints.saturating_add(1);
        true
    }

    #[inline]
    fn checkpoint_interval(&self) -> u32 { self.checkpoint_every }

    /// The mock has no trial boot: there is nothing to confirm.
    #[inline]
    fn confirm_image(&mut self) -> Result<(), FirmwareError> { Ok(()) }

    #[inline]
    fn erase_slot(&mut self) -> Result<(), FirmwareError> {
        self.buffer.clear();
        self.written = 0;
        self.erased = true;
        self.activated = false;
        self.checkpoint = None;
        log::debug!("[MockFW] Slot erased");
        Ok(())
    }

    /// Continue exactly at the last checkpoint; staged bytes after it are
    /// dropped.
    #[inline]
    fn resume(&mut self) -> Option<ResumeRecord> {
        let record = self.checkpoint.filter(|record| record.staged > 0)?;
        self.buffer.truncate(usize::try_from(record.staged).unwrap_or(usize::MAX));
        self.written = record.staged;
        self.erased = true;
        self.activated = false;
        Some(record)
    }

    #[inline]
    fn slot_size(&self) -> u32 { self.max_size }

    #[inline]
    fn verify(&mut self, expected_size: u32, _expected_hash: Option<&[u8]>) -> Result<(), FirmwareError> {
        if self.written != expected_size {
            log::warn!("[MockFW] Size mismatch: written={} expected={expected_size}", self.written);
            return Err(FirmwareError::VerifyFailed);
        }
        log::debug!("[MockFW] Verify OK: {expected_size} bytes");
        Ok(())
    }

    #[inline]
    fn write_block(&mut self, offset: u32, data: &[u8]) -> Result<(), FirmwareError> {
        if !self.erased {
            return Err(FirmwareError::WriteFailed);
        }
        let block_end = u32::try_from(data.len()).ok().and_then(|len| offset.checked_add(len));
        let Some(end) = block_end.filter(|candidate| *candidate <= self.max_size) else {
            return Err(FirmwareError::OutOfRange);
        };
        // Ensure we're writing sequentially
        if offset != self.written {
            return Err(FirmwareError::WriteFailed);
        }
        self.buffer.extend_from_slice(data).map_err(|error| {
            log::warn!("[MockFW] Slot buffer: {error}");
            FirmwareError::ImageTooLarge
        })?;
        self.written = end;
        log::debug!("[MockFW] Write {} bytes at offset {offset}, total={}", data.len(), self.written);
        Ok(())
    }
}
