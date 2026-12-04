//! Non-volatile storage abstraction for persistent Zigbee state.
//!
//! Zigbee devices need to persist:
//! - Network parameters (PAN ID, channel, addresses, keys)
//! - Binding table
//! - Group table
//! - Scene table
//! - OTA upgrade state
//! - Application attributes (e.g., on/off state, setpoints)
//!
//! This module provides a trait that platform backends implement
//! using their specific flash/EEPROM hardware.

/// NV storage item IDs — identifies what's being stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
#[non_exhaustive]
pub enum NvItemId {
    // Network parameters
    NwkPanId             = 0x0001,
    NwkChannel           = 0x0002,
    NwkShortAddress      = 0x0003,
    NwkExtendedPanId     = 0x0004,
    NwkIeeeAddress       = 0x0005,
    NwkKey               = 0x0006,
    NwkKeySeqNum         = 0x0007,
    NwkFrameCounter      = 0x0008,
    NwkDepth             = 0x0009,
    NwkParentAddress     = 0x000A,
    NwkUpdateId          = 0x000B,

    // APS parameters
    ApsTrustCenterAddress = 0x0020,
    ApsLinkKey           = 0x0021,
    ApsBindingTable      = 0x0022,
    ApsGroupTable        = 0x0023,

    // BDB parameters
    BdbNodeIsOnNetwork   = 0x0040,
    BdbCommissioningMode = 0x0041,
    BdbPrimaryChannelSet = 0x0042,
    BdbSecondaryChannelSet = 0x0043,
    BdbCommissioningGroupId = 0x0044,

    // Application data (0x0100+)
    AppEndpoint1         = 0x0100,
    AppEndpoint2         = 0x0101,
    AppEndpoint3         = 0x0102,
    AppCustomBase        = 0x0200,
}

impl From<NvItemId> for u16 {
    /// The item's record ID.
    #[inline]
    fn from(value: NvItemId) -> Self {
        match value {
            NvItemId::NwkPanId => 0x0001,
            NvItemId::NwkChannel => 0x0002,
            NvItemId::NwkShortAddress => 0x0003,
            NvItemId::NwkExtendedPanId => 0x0004,
            NvItemId::NwkIeeeAddress => 0x0005,
            NvItemId::NwkKey => 0x0006,
            NvItemId::NwkKeySeqNum => 0x0007,
            NvItemId::NwkFrameCounter => 0x0008,
            NvItemId::NwkDepth => 0x0009,
            NvItemId::NwkParentAddress => 0x000A,
            NvItemId::NwkUpdateId => 0x000B,
            NvItemId::ApsTrustCenterAddress => 0x0020,
            NvItemId::ApsLinkKey => 0x0021,
            NvItemId::ApsBindingTable => 0x0022,
            NvItemId::ApsGroupTable => 0x0023,
            NvItemId::BdbNodeIsOnNetwork => 0x0040,
            NvItemId::BdbCommissioningMode => 0x0041,
            NvItemId::BdbPrimaryChannelSet => 0x0042,
            NvItemId::BdbSecondaryChannelSet => 0x0043,
            NvItemId::BdbCommissioningGroupId => 0x0044,
            NvItemId::AppEndpoint1 => 0x0100,
            NvItemId::AppEndpoint2 => 0x0101,
            NvItemId::AppEndpoint3 => 0x0102,
            NvItemId::AppCustomBase => 0x0200,
        }
    }
}

/// NV storage error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NvError {
    /// Item too large for buffer.
    BufferTooSmall,
    /// Data corruption detected.
    Corrupt,
    /// Storage is full.
    Full,
    /// Hardware error during read/write.
    HardwareError,
    /// Item not found.
    NotFound,
}

/// Non-volatile storage trait — implement per platform.
///
/// # Platform implementations
/// - **ESP32**: `nvs_flash` partition
/// - **nRF52840**: `nrf-softdevice` flash or littlefs
/// - **STM32WB**: internal flash with wear leveling
/// - **Generic**: `embedded-storage` trait bridge
pub trait NvStorage {
    /// Compact/defragment the storage (if applicable).
    ///
    /// # Errors
    ///
    /// The backend's error if the storage could not be compacted.
    fn compact(&mut self) -> Result<(), NvError>;

    /// Delete an item from NV storage.
    ///
    /// # Errors
    ///
    /// [`NvError::NotFound`] if the item is not stored, or the backend's
    /// error.
    fn delete(&mut self, id: NvItemId) -> Result<(), NvError>;

    /// Check if an item exists.
    ///
    /// # Errors
    ///
    /// The backend's error if the storage could not be read.
    fn exists(&mut self, id: NvItemId) -> Result<bool, NvError>;

    /// Get the length of a stored item.
    ///
    /// # Errors
    ///
    /// [`NvError::NotFound`] if the item is not stored, or the backend's
    /// error.
    fn item_length(&mut self, id: NvItemId) -> Result<usize, NvError>;

    /// Read an item from NV storage.
    ///
    /// Returns the number of bytes read into `buf`.
    ///
    /// # Errors
    ///
    /// [`NvError::NotFound`] if the item is not stored,
    /// [`NvError::BufferTooSmall`] if it does not fit `buf`, or the backend's
    /// error.
    fn read(&mut self, id: NvItemId, buf: &mut [u8]) -> Result<usize, NvError>;

    /// Write an item to NV storage.
    ///
    /// # Errors
    ///
    /// [`NvError::Full`] if there is no room for it, or the backend's error.
    fn write(&mut self, id: NvItemId, data: &[u8]) -> Result<(), NvError>;
}

/// In-memory NV storage for testing (volatile — lost on reset).
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of the RAM backend (the crate's own tests name `nv_storage::RamNvStorage`); the rename \
              belongs to the integration step"
)]
pub struct RamNvStorage {
    /// The stored items, in no particular order.
    items: heapless::Vec<NvItem, 64>,
}

/// One stored item.
struct NvItem {
    /// The item's contents.
    data: heapless::Vec<u8, 128>,
    /// What the item is.
    id:   NvItemId,
}

impl RamNvStorage {
    /// Empty storage.
    #[inline]
    #[must_use = "the storage is only built"]
    pub const fn new() -> Self { Self { items: heapless::Vec::new() } }
}

impl Default for RamNvStorage {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl NvStorage for RamNvStorage {
    #[inline]
    fn compact(&mut self) -> Result<(), NvError> {
        Ok(()) // RAM storage doesn't need compaction
    }

    #[inline]
    fn delete(&mut self, id: NvItemId) -> Result<(), NvError> {
        let pos = self.items.iter().position(|item| item.id == id).ok_or(NvError::NotFound)?;
        self.items.swap_remove(pos);
        Ok(())
    }

    #[inline]
    fn exists(&mut self, id: NvItemId) -> Result<bool, NvError> { Ok(self.items.iter().any(|item| item.id == id)) }

    #[inline]
    fn item_length(&mut self, id: NvItemId) -> Result<usize, NvError> {
        self.items.iter().find(|item| item.id == id).map(|item| item.data.len()).ok_or(NvError::NotFound)
    }

    #[inline]
    fn read(&mut self, id: NvItemId, buf: &mut [u8]) -> Result<usize, NvError> {
        let item = self.items.iter().find(|stored| stored.id == id).ok_or(NvError::NotFound)?;
        buf.get_mut(..item.data.len()).ok_or(NvError::BufferTooSmall)?.copy_from_slice(&item.data);
        Ok(item.data.len())
    }

    #[inline]
    fn write(&mut self, id: NvItemId, data: &[u8]) -> Result<(), NvError> {
        // Update existing
        if let Some(item) = self.items.iter_mut().find(|stored| stored.id == id) {
            item.data.clear();
            item.data.extend_from_slice(data).map_err(|_full| NvError::Full)?;
            return Ok(());
        }
        // New item
        let mut nv_data = heapless::Vec::new();
        nv_data.extend_from_slice(data).map_err(|_full| NvError::Full)?;
        self.items.push(NvItem { data: nv_data, id }).map_err(|_full| NvError::Full)?;
        Ok(())
    }
}
