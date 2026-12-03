//! OTA Upgrade cluster (0x0019) — client-side implementation.
//!
//! Implements the Zigbee OTA client state machine:
//! - Idle → query server for new image
//! - Downloading → block-by-block image transfer
//! - Verifying → check image integrity
//! - `WaitingActivate` → ready for reboot
//!
//! The runtime's `OtaManager` drives this state machine and uses
//! a `FirmwareWriter` to persist the downloaded image to flash.

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{
        AttributeStoreAccess,
        AttributeStoreMutAccess,
        Cluster,
        ClusterRole,
        ota_image::OtaImageHeader,
        status_byte,
    },
    data_types::{ZclDataType, ZclValue},
};
use core::ops::RangeInclusive;

// ── Attribute IDs ───────────────────────────────────────────────

pub const ATTR_UPGRADE_SERVER_ID: AttributeId = AttributeId(0x0000);
pub const ATTR_FILE_OFFSET: AttributeId = AttributeId(0x0001);
pub const ATTR_CURRENT_FILE_VERSION: AttributeId = AttributeId(0x0002);
pub const ATTR_CURRENT_STACK_VERSION: AttributeId = AttributeId(0x0003);
pub const ATTR_DOWNLOADED_FILE_VERSION: AttributeId = AttributeId(0x0004);
pub const ATTR_DOWNLOADED_STACK_VERSION: AttributeId = AttributeId(0x0005);
pub const ATTR_IMAGE_UPGRADE_STATUS: AttributeId = AttributeId(0x0006);
pub const ATTR_MANUFACTURER_ID: AttributeId = AttributeId(0x0007);
pub const ATTR_IMAGE_TYPE_ID: AttributeId = AttributeId(0x0008);
pub const ATTR_MIN_BLOCK_PERIOD: AttributeId = AttributeId(0x0009);

// ── Command IDs ─────────────────────────────────────────────────

// Client → Server
pub const CMD_QUERY_NEXT_IMAGE_REQUEST: CommandId = CommandId(0x01);
pub const CMD_IMAGE_BLOCK_REQUEST: CommandId = CommandId(0x03);
pub const CMD_IMAGE_PAGE_REQUEST: CommandId = CommandId(0x04);
pub const CMD_UPGRADE_END_REQUEST: CommandId = CommandId(0x06);

// Server → Client
pub const CMD_IMAGE_NOTIFY: CommandId = CommandId(0x00);
pub const CMD_QUERY_NEXT_IMAGE_RESPONSE: CommandId = CommandId(0x02);
pub const CMD_IMAGE_BLOCK_RESPONSE: CommandId = CommandId(0x05);
pub const CMD_UPGRADE_END_RESPONSE: CommandId = CommandId(0x07);

// ── Image Upgrade Status values ─────────────────────────────────

pub const STATUS_NORMAL: u8 = 0x00;
pub const STATUS_DOWNLOAD_IN_PROGRESS: u8 = 0x01;
pub const STATUS_DOWNLOAD_COMPLETE: u8 = 0x02;
pub const STATUS_WAITING_TO_UPGRADE: u8 = 0x03;
pub const STATUS_COUNT_DOWN: u8 = 0x04;
pub const STATUS_WAIT_FOR_MORE: u8 = 0x05;

// ── Default block size ──────────────────────────────────────────

/// Safe block size that fits in a single MAC frame without APS fragmentation.
pub const DEFAULT_BLOCK_SIZE: u8 = 48;

/// The largest block this client stores: the capacity of
/// [`ImageBlockResponse::data`] and of [`OtaAction::WriteBlock`].
const MAX_BLOCK_SIZE: u8 = 64;

/// The `CurrentZigbeeStackVersion` of this stack: Zigbee PRO.
const STACK_VERSION_ZIGBEE_PRO: u16 = 0x0002;

/// The status byte of a successful response.
const RESPONSE_SUCCESS: u8 = status_byte(ZclStatus::Success);

/// The status byte of an Image Block Response asking the client to wait.
const RESPONSE_WAIT_FOR_DATA: u8 = status_byte(ZclStatus::WaitForData);

/// Image Notify payload types (ZCL r8 §11.13.3.2.1) are 0 to 3; each one
/// carries one more field, and the payload is at least this long.
const NOTIFY_MIN_LEN: [usize; 4] = [0, 4, 6, 10];

/// The Image Notify `QueryJitter` range; an empty notify (legacy servers)
/// counts as the largest value.
const NOTIFY_JITTER: RangeInclusive<u8> = 1..=100;

/// An Image Notify manufacturer code or image type that matches any device.
const NOTIFY_WILDCARD_16: u16 = 0xFFFF;

/// An Image Notify file version that matches any version.
const NOTIFY_WILDCARD_VERSION: u32 = 0xFFFF_FFFF;

/// The Upgrade End Response upgrade time telling the client to wait for a
/// later Upgrade End Response.
const UPGRADE_TIME_WAIT_FOR_COMMAND: u32 = 0xFFFF_FFFF;

/// The attributes of a new cluster with their values, in registration order:
/// unknown server, offset, downloaded versions and block period; the
/// running version and the device's image identity are filled in by
/// [`OtaCluster::new`].
const ATTRIBUTES: [AttributeValue; 10] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_UPGRADE_SERVER_ID,
            ZclDataType::IeeeAddr,
            AttributeAccess::ReadOnly,
            "UpgradeServerID",
        ),
        value:      ZclValue::IeeeAddr(u64::MAX),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_FILE_OFFSET,
            ZclDataType::U32,
            AttributeAccess::ReadOnly,
            "FileOffset",
        ),
        value:      ZclValue::U32(u32::MAX),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_CURRENT_FILE_VERSION,
            ZclDataType::U32,
            AttributeAccess::ReadOnly,
            "CurrentFileVersion",
        ),
        value:      ZclValue::U32(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_CURRENT_STACK_VERSION,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "CurrentZigbeeStackVersion",
        ),
        value:      ZclValue::U16(STACK_VERSION_ZIGBEE_PRO),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_DOWNLOADED_FILE_VERSION,
            ZclDataType::U32,
            AttributeAccess::ReadOnly,
            "DownloadedFileVersion",
        ),
        value:      ZclValue::U32(u32::MAX),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_DOWNLOADED_STACK_VERSION,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "DownloadedZigbeeStackVersion",
        ),
        value:      ZclValue::U16(u16::MAX),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_IMAGE_UPGRADE_STATUS,
            ZclDataType::Enum8,
            AttributeAccess::ReadOnly,
            "ImageUpgradeStatus",
        ),
        value:      ZclValue::Enum8(STATUS_NORMAL),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MANUFACTURER_ID,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ManufacturerID",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_IMAGE_TYPE_ID,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ImageTypeID",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_BLOCK_PERIOD,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "MinimumBlockPeriod",
        ),
        value:      ZclValue::U16(0),
    },
];

// ── OTA State Machine ───────────────────────────────────────────

/// OTA client state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `clusters::ota::OtaState`; the rename belongs to the integration \
              step"
)]
pub enum OtaState {
    /// OTA completed successfully.
    Done,
    /// Downloading image block-by-block.
    Downloading {
        /// Current file offset.
        offset:     u32,
        /// Total image size.
        total_size: u32,
    },
    /// OTA failed.
    Failed,
    /// No OTA in progress.
    Idle,
    /// Query Next Image Request sent, waiting for response.
    QuerySent,
    /// Download complete, verifying image.
    Verifying,
    /// Waiting for server-specified delay before retrying.
    WaitForData {
        /// Seconds to wait.
        delay_secs:      u32,
        /// Saved download offset to resume from.
        download_offset: u32,
        /// Saved download total size.
        download_total:  u32,
        /// Timer countdown.
        elapsed:         u32,
    },
    /// Image verified, waiting for activation.
    WaitingActivate,
    /// Image is verified and waiting for the server-selected upgrade time.
    WaitingUpgrade {
        /// Seconds from the Upgrade End Response to the upgrade.
        delay_secs: u32,
        /// Seconds counted so far.
        elapsed:    u32,
    },
    /// Server deferred activation until a later Upgrade End Response.
    WaitingUpgradeCommand,
}

impl OtaState {
    /// Get the total download size (only valid during Downloading).
    #[inline]
    #[must_use = "the size is only read"]
    pub const fn download_total(&self) -> u32 {
        if let Self::Downloading { offset: _, total_size } = *self { total_size } else { 0 }
    }
}

// ── Actions returned by the OTA engine ──────────────────────────

/// Actions the runtime should perform after processing an OTA command.
#[derive(Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime matches every action without a wildcard arm; the switch belongs to the integration step"
)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `clusters::ota::OtaAction`; the rename belongs to the integration \
              step"
)]
pub enum OtaAction {
    /// Activate the new firmware image and reboot.
    ActivateImage,
    /// Nothing to do.
    None,
    /// Send an Image Block Request.
    SendBlockRequest(ImageBlockRequest),
    /// Send an Upgrade End Request (success or failure).
    SendEndRequest(UpgradeEndRequest),
    /// Send a Query Next Image Request.
    SendQuery(QueryNextImageRequest),
    /// Wait N seconds before the next action.
    Wait(u32),
    /// Write a block of data to the firmware slot.
    WriteBlock {
        /// The block's bytes.
        data:   heapless::Vec<u8, 64>,
        /// The block's offset in the image file.
        offset: u32,
    },
}

/// Result of processing one OTA server command.
#[derive(Debug)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime receives `clusters::ota::OtaCommandOutcome` by name; the rename belongs to the \
              integration step"
)]
pub struct OtaCommandOutcome {
    /// Whether the command matched the current OTA transaction.
    pub accepted: bool,
    /// Action for the runtime to perform.
    pub action:   OtaAction,
}

// ── Command structures ──────────────────────────────────────────

/// Query Next Image Request (client → server).
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-tests builds requests with struct literals; a constructor belongs to the integration step"
)]
pub struct QueryNextImageRequest {
    /// The client's running file version.
    pub current_file_version: u32,
    /// Field control: bit 0 = hardware version present.
    pub field_control:        u8,
    /// The client's hardware version, sent when present.
    pub hardware_version:     Option<u16>,
    /// The client's image type.
    pub image_type:           u16,
    /// The client's manufacturer code.
    pub manufacturer_code:    u16,
}

impl QueryNextImageRequest {
    /// Serialize into a buffer. Returns bytes written.
    /// Returns 0 (nothing written) if `buf` is too small.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let [mfr0, mfr1] = self.manufacturer_code.to_le_bytes();
        let [type0, type1] = self.image_type.to_le_bytes();
        let [ver0, ver1, ver2, ver3] = self.current_file_version.to_le_bytes();
        let fixed = [self.field_control, mfr0, mfr1, type0, type1, ver0, ver1, ver2, ver3];
        match self.hardware_version {
            Some(hardware_version) => {
                let [hw0, hw1] = hardware_version.to_le_bytes();
                let [fc, m0, m1, t0, t1, v0, v1, v2, v3] = fixed;
                write(buf, &[fc, m0, m1, t0, t1, v0, v1, v2, v3, hw0, hw1])
            },
            None => write(buf, &fixed),
        }
    }
}

/// Query Next Image Response (server → client).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct QueryNextImageResponse {
    /// The offered file version (success only).
    pub file_version:      Option<u32>,
    /// The offered image size (success only).
    pub image_size:        Option<u32>,
    /// The offered image type (success only).
    pub image_type:        Option<u16>,
    /// The offered manufacturer code (success only).
    pub manufacturer_code: Option<u16>,
    /// The response status.
    pub status:            u8,
}

impl QueryNextImageResponse {
    /// Parse from payload bytes.
    #[inline]
    #[must_use = "the response is only parsed"]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let (&status, mut rest) = data.split_first()?;
        if status != RESPONSE_SUCCESS {
            // No image available
            return Some(Self {
                file_version: None,
                image_size: None,
                image_type: None,
                manufacturer_code: None,
                status,
            });
        }
        // Success response: status(1) + mfg(2) + type(2) + version(4) + size(4)
        // = 13
        let manufacturer_code = u16::from_le_bytes(take(&mut rest)?);
        let image_type = u16::from_le_bytes(take(&mut rest)?);
        let file_version = u32::from_le_bytes(take(&mut rest)?);
        let image_size = u32::from_le_bytes(take(&mut rest)?);
        Some(Self {
            file_version: Some(file_version),
            image_size: Some(image_size),
            image_type: Some(image_type),
            manufacturer_code: Some(manufacturer_code),
            status,
        })
    }
}

/// Image Block Request (client → server).
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-tests builds requests with struct literals; a constructor belongs to the integration step"
)]
pub struct ImageBlockRequest {
    /// Field control (no optional fields are sent).
    pub field_control:     u8,
    /// Offset of the requested block in the image file.
    pub file_offset:       u32,
    /// The requested file version.
    pub file_version:      u32,
    /// The requested image type.
    pub image_type:        u16,
    /// The requested manufacturer code.
    pub manufacturer_code: u16,
    /// The largest block the client accepts.
    pub max_data_size:     u8,
}

impl ImageBlockRequest {
    /// Serialize into a buffer. Returns bytes written.
    /// Returns 0 (nothing written) if `buf` is too small.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let [mfr0, mfr1] = self.manufacturer_code.to_le_bytes();
        let [type0, type1] = self.image_type.to_le_bytes();
        let [ver0, ver1, ver2, ver3] = self.file_version.to_le_bytes();
        let [off0, off1, off2, off3] = self.file_offset.to_le_bytes();
        write(buf, &[
            self.field_control,
            mfr0,
            mfr1,
            type0,
            type1,
            ver0,
            ver1,
            ver2,
            ver3,
            off0,
            off1,
            off2,
            off3,
            self.max_data_size,
        ])
    }
}

/// Image Block Response (server → client) — success variant.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImageBlockResponse {
    /// The block's bytes.
    pub data:              heapless::Vec<u8, 64>,
    /// The number of bytes in the block.
    pub data_size:         u8,
    /// Offset of the block in the image file.
    pub file_offset:       u32,
    /// The image's file version.
    pub file_version:      u32,
    /// The image's type.
    pub image_type:        u16,
    /// The image's manufacturer code.
    pub manufacturer_code: u16,
    /// The response status.
    pub status:            u8,
}

/// Image Block Response — `WaitForData` variant.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ImageBlockWaitForData {
    /// The server's current UTC time (0 = the server has no time).
    pub current_time:         u32,
    /// The server's `MinimumBlockPeriod` in milliseconds.
    pub minimum_block_period: u16,
    /// When the client should request again.
    pub request_time:         u32,
}

/// Parsed Image Block Response (either success or wait).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ParsedBlockResponse {
    /// Any other status.
    Error(u8),
    /// A block of the image.
    Success(ImageBlockResponse),
    /// The server asks the client to request the block later.
    WaitForData(ImageBlockWaitForData),
}

impl ParsedBlockResponse {
    /// Parse from payload bytes.
    ///
    /// Returns `None` for truncated payloads and for success blocks carrying
    /// more than 64 data bytes (the maximum `max_data_size` this client
    /// requests), so data is never silently truncated.
    #[inline]
    #[must_use = "the response is only parsed"]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let (&status, mut rest) = data.split_first()?;
        match status {
            RESPONSE_SUCCESS => {
                let manufacturer_code = u16::from_le_bytes(take(&mut rest)?);
                let image_type = u16::from_le_bytes(take(&mut rest)?);
                let file_version = u32::from_le_bytes(take(&mut rest)?);
                let file_offset = u32::from_le_bytes(take(&mut rest)?);
                let [data_size] = take(&mut rest)?;
                // Validate that the payload actually contains data_size bytes
                let Some(block) = rest.get(..usize::from(data_size)) else {
                    log::warn!("[OTA] Block truncated: expected {data_size} bytes, got {}", rest.len());
                    return None;
                };
                // A block larger than the 64-byte buffer cannot be stored
                // without dropping bytes; reject it rather than truncate.
                let block_data = heapless::Vec::from_slice(block).ok()?;
                Some(Self::Success(ImageBlockResponse {
                    data: block_data,
                    data_size,
                    file_offset,
                    file_version,
                    image_type,
                    manufacturer_code,
                    status,
                }))
            },
            RESPONSE_WAIT_FOR_DATA => {
                let current_time = u32::from_le_bytes(take(&mut rest)?);
                let request_time = u32::from_le_bytes(take(&mut rest)?);
                let minimum_block_period = u16::from_le_bytes(take(&mut rest)?);
                Some(Self::WaitForData(ImageBlockWaitForData { current_time, minimum_block_period, request_time }))
            },
            _ => Some(Self::Error(status)),
        }
    }
}

/// Upgrade End Request (client → server).
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-tests builds requests with struct literals; a constructor belongs to the integration step"
)]
pub struct UpgradeEndRequest {
    /// The image's file version.
    pub file_version:      u32,
    /// The image's type.
    pub image_type:        u16,
    /// The image's manufacturer code.
    pub manufacturer_code: u16,
    /// The outcome of the download (a ZCL status byte).
    pub status:            u8,
}

impl UpgradeEndRequest {
    /// Serialize into a buffer. Returns bytes written.
    /// Returns 0 (nothing written) if `buf` is too small.
    #[inline]
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let [mfr0, mfr1] = self.manufacturer_code.to_le_bytes();
        let [type0, type1] = self.image_type.to_le_bytes();
        let [ver0, ver1, ver2, ver3] = self.file_version.to_le_bytes();
        write(buf, &[self.status, mfr0, mfr1, type0, type1, ver0, ver1, ver2, ver3])
    }
}

/// Upgrade End Response (server → client).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct UpgradeEndResponse {
    /// The server's current UTC time (0 = the server has no time).
    pub current_time:      u32,
    /// The image's file version.
    pub file_version:      u32,
    /// The image's type.
    pub image_type:        u16,
    /// The image's manufacturer code.
    pub manufacturer_code: u16,
    /// When to upgrade: 0 = now, `0xFFFFFFFF` = wait for a later response.
    pub upgrade_time:      u32,
}

impl UpgradeEndResponse {
    /// Parse from payload bytes.
    #[inline]
    #[must_use = "the response is only parsed"]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let mut rest = data;
        let manufacturer_code = u16::from_le_bytes(take(&mut rest)?);
        let image_type = u16::from_le_bytes(take(&mut rest)?);
        let file_version = u32::from_le_bytes(take(&mut rest)?);
        let current_time = u32::from_le_bytes(take(&mut rest)?);
        let upgrade_time = u32::from_le_bytes(take(&mut rest)?);
        Some(Self { current_time, file_version, image_type, manufacturer_code, upgrade_time })
    }
}

// ── OTA Cluster ─────────────────────────────────────────────────

/// OTA Upgrade cluster (client-side).
///
/// Manages OTA attributes and provides command parsing/building.
/// The actual download state machine is driven by the runtime's `OtaManager`.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `clusters::ota::OtaCluster`; the rename belongs to the integration \
              step"
)]
pub struct OtaCluster {
    /// Block size to request.
    block_size:        u8,
    /// The running firmware's file version.
    current_version:   u32,
    /// Hardware version (included in `QueryNextImageRequest` if set).
    hardware_version:  Option<u16>,
    /// The device's image type.
    image_type:        u16,
    /// The device's manufacturer code.
    manufacturer_code: u16,
    /// Caller-provided random value for `QueryJitter` selection.
    notify_random:     Option<u8>,
    /// The download state.
    state:             OtaState,
    /// The cluster's attributes.
    store:             AttributeStore<12>,
    /// Total image size being downloaded.
    target_size:       u32,
    /// Target version being downloaded (set by query response).
    target_version:    u32,
}

impl OtaCluster {
    /// Abort the current OTA operation.
    #[inline]
    pub fn abort(&mut self) {
        self.state = OtaState::Idle;
        self.store.update(ATTR_IMAGE_UPGRADE_STATUS, ZclValue::Enum8(STATUS_NORMAL));
        self.store.update(ATTR_FILE_OFFSET, ZclValue::U32(u32::MAX));
    }

    /// The Image Block Request for the block at `offset` of the target image.
    const fn build_block_request(&self, offset: u32) -> OtaAction {
        OtaAction::SendBlockRequest(ImageBlockRequest {
            field_control:     0x00,
            file_offset:       offset,
            file_version:      self.target_version,
            image_type:        self.image_type,
            manufacturer_code: self.manufacturer_code,
            max_data_size:     self.block_size,
        })
    }

    /// Fail the transfer, reporting `status` in the Upgrade End Request
    /// (`INVALID_IMAGE` / `ABORT`, ZCL r8 §11.13.9).
    fn fail_with(&mut self, status: ZclStatus) -> OtaAction {
        self.state = OtaState::Failed;
        self.store.update(ATTR_IMAGE_UPGRADE_STATUS, ZclValue::Enum8(STATUS_NORMAL));
        OtaAction::SendEndRequest(UpgradeEndRequest {
            file_version:      self.target_version,
            image_type:        self.image_type,
            manufacturer_code: self.manufacturer_code,
            status:            status_byte(status),
        })
    }

    /// Store a block that arrived for the download expected at
    /// `expected_offset`.
    fn handle_block(&mut self, block: ImageBlockResponse, expected_offset: u32) -> OtaAction {
        if (block.manufacturer_code, block.image_type, block.file_version) != self.target_image()
            || block.file_offset != expected_offset
        {
            log::warn!("[OTA] Ignoring block for a different image or offset");
            return OtaAction::None;
        }
        let Some(new_offset) = block.file_offset.checked_add(u32::from(block.data_size)) else {
            log::warn!("[OTA] Rejecting image block with overflowing offset");
            return self.mark_failed();
        };
        if block.data_size == 0 || new_offset > self.target_size {
            log::warn!("[OTA] Rejecting empty or oversized image block");
            return self.mark_failed();
        }
        // Never advance the offset beyond the bytes actually stored,
        // and never accept more than the requested MaxDataSize.
        if block.data_size > self.block_size || block.data.len() != usize::from(block.data_size) {
            log::warn!("[OTA] Block exceeds requested MaxDataSize, aborting");
            return self.fail_with(ZclStatus::Abort);
        }

        // Update state
        self.state = OtaState::Downloading { offset: new_offset, total_size: self.target_size };
        self.store.update(ATTR_FILE_OFFSET, ZclValue::U32(new_offset));

        log::debug!(
            "[OTA] Block: offset={} size={} progress={}%",
            block.file_offset,
            block.data_size,
            self.progress_percent()
        );

        // Return write action — runtime will write then request next
        // block
        OtaAction::WriteBlock { data: block.data, offset: block.file_offset }
    }

    /// Handle an Image Block Response.
    fn handle_block_response(&mut self, payload: &[u8]) -> OtaAction {
        // State guard: only accept block responses during download or wait,
        // which also know where the download continues.
        let (offset, total) = match self.state {
            OtaState::Downloading { offset, total_size } => (offset, total_size),
            OtaState::WaitForData { delay_secs: _, download_offset, download_total, elapsed: _ } => {
                (download_offset, download_total)
            },
            OtaState::Done
            | OtaState::Failed
            | OtaState::Idle
            | OtaState::QuerySent
            | OtaState::Verifying
            | OtaState::WaitingActivate
            | OtaState::WaitingUpgrade { delay_secs: _, elapsed: _ }
            | OtaState::WaitingUpgradeCommand => {
                log::warn!("[OTA] Block Response in wrong state {:?}, ignoring", self.state);
                return OtaAction::None;
            },
        };

        let Some(parsed) = ParsedBlockResponse::parse(payload) else {
            // A success block claiming more data than requested cannot be
            // stored without a hole; abort instead of stalling (§11.13.8).
            if payload.first() == Some(&RESPONSE_SUCCESS) && payload.get(13).is_some_and(|&size| size > self.block_size)
            {
                log::warn!("[OTA] Block larger than MaxDataSize, aborting");
                return self.fail_with(ZclStatus::Abort);
            }
            log::warn!("[OTA] Failed to parse Block Response");
            return OtaAction::None;
        };

        match parsed {
            ParsedBlockResponse::Success(block) => self.handle_block(block, offset),
            ParsedBlockResponse::WaitForData(wait) => {
                let delay = wait.request_time.saturating_sub(wait.current_time);
                self.store.update(ATTR_MIN_BLOCK_PERIOD, ZclValue::U16(wait.minimum_block_period));
                log::debug!("[OTA] Server says wait {delay} seconds");
                // Save current download position so we can resume
                if delay == 0 {
                    self.state = OtaState::Downloading { offset, total_size: total };
                    self.build_block_request(offset)
                } else {
                    self.state = OtaState::WaitForData {
                        delay_secs:      delay,
                        download_offset: offset,
                        download_total:  total,
                        elapsed:         0,
                    };
                    OtaAction::Wait(delay)
                }
            },
            ParsedBlockResponse::Error(status) => {
                log::warn!("[OTA] Block response error: 0x{status:02X}");
                // Transition to failed and send Upgrade End Request so server
                // stops waiting
                self.mark_failed()
            },
        }
    }

    /// Handle an Upgrade End Response.
    fn handle_end_response(&mut self, payload: &[u8]) -> OtaAction {
        if !matches!(self.state, OtaState::WaitingActivate | OtaState::WaitingUpgradeCommand) {
            log::warn!("[OTA] Ignoring End Response outside WaitingActivate");
            return OtaAction::None;
        }
        let Some(resp) = UpgradeEndResponse::parse(payload) else {
            log::warn!("[OTA] Failed to parse End Response");
            return OtaAction::None;
        };
        if (resp.manufacturer_code, resp.image_type, resp.file_version) != self.target_image() {
            log::warn!("[OTA] Ignoring End Response for a different image");
            return OtaAction::None;
        }

        // upgrade_time == 0 means upgrade immediately
        // upgrade_time == 0xFFFFFFFF means wait for another command
        if resp.upgrade_time == UPGRADE_TIME_WAIT_FOR_COMMAND {
            log::info!("[OTA] Server says wait for signal");
            self.state = OtaState::WaitingUpgradeCommand;
            OtaAction::None
        } else if resp.upgrade_time == 0 || resp.upgrade_time <= resp.current_time {
            log::info!("[OTA] Server says upgrade NOW");
            self.state = OtaState::Done;
            OtaAction::ActivateImage
        } else {
            let delay = resp.upgrade_time.saturating_sub(resp.current_time);
            log::info!("[OTA] Server says upgrade in {delay} seconds");
            self.state = OtaState::WaitingUpgrade { delay_secs: delay, elapsed: 0 };
            self.store.update(ATTR_IMAGE_UPGRADE_STATUS, ZclValue::Enum8(STATUS_COUNT_DOWN));
            OtaAction::Wait(delay)
        }
    }

    /// Handle an Image Notify.
    fn handle_image_notify(&mut self, payload: &[u8]) -> OtaAction {
        // A notify is only acted on when no transfer is in progress; a
        // previously failed transfer may be restarted.
        if !matches!(self.state, OtaState::Idle | OtaState::Failed) {
            log::debug!("[OTA] Image Notify received in state {:?}, ignoring", self.state);
            return OtaAction::None;
        }

        // ImageNotify (ZCL r8 §11.13.3): payload type, QueryJitter, then
        //   type 1 = +mfg, 2 = +image_type, 3 = +file version.
        // Fields that are present and don't match our device are ignored.
        // An empty notify is tolerated as "type 0, jitter 100" (legacy
        // servers); any present-but-invalid field rejects the command.
        let (payload_type, jitter) = match *payload {
            [] => (0, *NOTIFY_JITTER.end()),
            [payload_type] => (payload_type, 0),
            [payload_type, jitter, ..] => (payload_type, jitter),
        };
        let min_len = NOTIFY_MIN_LEN.get(usize::from(payload_type));
        if min_len.is_none_or(|&len| payload.len() < len) || !NOTIFY_JITTER.contains(&jitter) {
            log::debug!("[OTA] Malformed Image Notify");
            return OtaAction::None;
        }
        let not_for_us =
            |field: Option<u16>, ours: u16| field.is_some_and(|value| value != NOTIFY_WILDCARD_16 && value != ours);
        if payload_type >= 1 && not_for_us(le_u16_at(payload, 2), self.manufacturer_code) {
            log::debug!("[OTA] ImageNotify mfg not for us");
            return OtaAction::None;
        }
        if payload_type >= 2 && not_for_us(le_u16_at(payload, 4), self.image_type) {
            log::debug!("[OTA] ImageNotify type not for us");
            return OtaAction::None;
        }
        if payload_type >= 3
            && le_u32_at(payload, 6).is_some_and(|ver| ver != NOTIFY_WILDCARD_VERSION && ver == self.current_version)
        {
            log::debug!("[OTA] ImageNotify version matches current, ignoring");
            return OtaAction::None;
        }
        // QueryJitter: only devices drawing a value <= jitter respond.
        if let Some(random) = self.notify_random.take()
            && random > jitter
        {
            log::debug!("[OTA] ImageNotify jitter: not selected");
            return OtaAction::None;
        }

        log::info!("[OTA] Image Notify received \u{2014} starting query");
        self.start_query()
    }

    /// Handle a Query Next Image Response.
    fn handle_query_response(&mut self, payload: &[u8]) -> OtaAction {
        // State guard: only accept query response when we're waiting for one
        if self.state != OtaState::QuerySent {
            log::warn!("[OTA] Query Response in wrong state {:?}, ignoring", self.state);
            return OtaAction::None;
        }

        let Some(resp) = QueryNextImageResponse::parse(payload) else {
            log::warn!("[OTA] Failed to parse Query Response");
            self.state = OtaState::Idle;
            return OtaAction::None;
        };

        if resp.status != RESPONSE_SUCCESS {
            log::info!("[OTA] No new image available (status=0x{:02X})", resp.status);
            self.state = OtaState::Idle;
            return OtaAction::None;
        }

        let version = resp.file_version.unwrap_or(0);
        let size = resp.image_size.unwrap_or(0);
        if resp.manufacturer_code != Some(self.manufacturer_code)
            || resp.image_type != Some(self.image_type)
            || version <= self.current_version
            || size == 0
        {
            log::warn!("[OTA] Ignoring invalid Query Response image metadata");
            self.state = OtaState::Idle;
            return OtaAction::None;
        }

        log::info!("[OTA] New image available: version=0x{version:08X} size={size}");

        self.target_version = version;
        self.target_size = size;
        self.state = OtaState::Downloading { offset: 0, total_size: size };

        self.store.update(ATTR_IMAGE_UPGRADE_STATUS, ZclValue::Enum8(STATUS_DOWNLOAD_IN_PROGRESS));
        self.store.update(ATTR_FILE_OFFSET, ZclValue::U32(0));

        self.build_block_request(0)
    }

    /// Check if download is complete (all bytes received).
    #[inline]
    #[must_use = "the progress is only read"]
    pub const fn is_download_complete(&self) -> bool {
        matches!(self.state, OtaState::Downloading { offset, total_size } if offset >= total_size)
    }

    /// Mark download as complete and transition to Verifying.
    #[inline]
    pub fn mark_download_complete(&mut self) {
        self.state = OtaState::Verifying;
        self.store.update(ATTR_IMAGE_UPGRADE_STATUS, ZclValue::Enum8(STATUS_DOWNLOAD_COMPLETE));
        self.store.update(ATTR_DOWNLOADED_FILE_VERSION, ZclValue::U32(self.target_version));
    }

    /// Mark OTA as failed.
    #[inline]
    pub fn mark_failed(&mut self) -> OtaAction { self.fail_with(ZclStatus::InvalidImage) }

    /// Mark verification passed, move to `WaitingActivate`.
    #[inline]
    pub fn mark_verified(&mut self) -> OtaAction {
        self.state = OtaState::WaitingActivate;
        self.store.update(ATTR_IMAGE_UPGRADE_STATUS, ZclValue::Enum8(STATUS_WAITING_TO_UPGRADE));
        OtaAction::SendEndRequest(UpgradeEndRequest {
            file_version:      self.target_version,
            image_type:        self.image_type,
            manufacturer_code: self.manufacturer_code,
            status:            RESPONSE_SUCCESS,
        })
    }

    /// An idle client of the image `manufacturer_code`/`image_type` running
    /// `current_version`.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(manufacturer_code: u16, image_type: u16, current_version: u32) -> Self {
        let mut store = AttributeStore::from_array(ATTRIBUTES);
        store.update(ATTR_CURRENT_FILE_VERSION, ZclValue::U32(current_version));
        store.update(ATTR_MANUFACTURER_ID, ZclValue::U16(manufacturer_code));
        store.update(ATTR_IMAGE_TYPE_ID, ZclValue::U16(image_type));
        Self {
            block_size: DEFAULT_BLOCK_SIZE,
            current_version,
            hardware_version: None,
            image_type,
            manufacturer_code,
            notify_random: None,
            state: OtaState::Idle,
            store,
            target_size: 0,
            target_version: 0,
        }
    }

    /// Build the next block request for the current download offset.
    #[inline]
    #[must_use = "the request is only built"]
    pub const fn next_block_request(&self) -> OtaAction {
        if let OtaState::Downloading { offset, total_size } = self.state
            && offset < total_size
        {
            self.build_block_request(offset)
        } else {
            OtaAction::None
        }
    }

    /// Process an incoming server→client OTA command.
    ///
    /// Returns the action(s) the runtime should perform.
    #[inline]
    pub fn process_server_command(&mut self, cmd_id: u8, payload: &[u8]) -> OtaAction {
        self.process_server_command_with_outcome(cmd_id, payload).action
    }

    /// Process an OTA command and report whether it matched the active
    /// transaction.
    #[inline]
    pub fn process_server_command_with_outcome(&mut self, cmd_id: u8, payload: &[u8]) -> OtaCommandOutcome {
        let previous_state = self.state;
        let action = match CommandId(cmd_id) {
            CMD_IMAGE_NOTIFY => self.handle_image_notify(payload),
            CMD_QUERY_NEXT_IMAGE_RESPONSE => self.handle_query_response(payload),
            CMD_IMAGE_BLOCK_RESPONSE => self.handle_block_response(payload),
            CMD_UPGRADE_END_RESPONSE => self.handle_end_response(payload),
            _ => {
                log::warn!("[OTA] Unknown server command: 0x{cmd_id:02X}");
                OtaAction::None
            },
        };
        let accepted = !matches!(action, OtaAction::None) || self.state != previous_state;
        OtaCommandOutcome { accepted, action }
    }

    /// Download progress as percentage (0-100).
    #[inline]
    #[must_use = "the progress is only read"]
    pub fn progress_percent(&self) -> u8 {
        match self.state {
            OtaState::Downloading { offset, total_size } => {
                let percent = u64::from(offset).saturating_mul(100).checked_div(u64::from(total_size)).unwrap_or(0);
                u8::try_from(percent).unwrap_or(u8::MAX)
            },
            OtaState::Verifying
            | OtaState::WaitingActivate
            | OtaState::WaitingUpgradeCommand
            | OtaState::WaitingUpgrade { delay_secs: _, elapsed: _ }
            | OtaState::Done => 100,
            OtaState::Failed
            | OtaState::Idle
            | OtaState::QuerySent
            | OtaState::WaitForData { delay_secs: _, download_offset: _, download_total: _, elapsed: _ } => 0,
        }
    }

    /// Continue a freshly started download at `offset` instead of 0.
    ///
    /// Valid only directly after a Query Next Image Response started a
    /// download (`Downloading { offset: 0, .. }`) and for
    /// `0 < offset < total_size`; the caller must already hold the first
    /// `offset` bytes of this exact image. The OTA server answers Image Block
    /// Requests at any offset (ZCL r8 §11.13.6.2), so this only changes where
    /// the client asks. Returns [`OtaAction::None`] (state unchanged) when
    /// the download cannot be resumed at `offset`.
    #[inline]
    pub fn resume_download(&mut self, offset: u32) -> OtaAction {
        if let OtaState::Downloading { offset: 0, total_size } = self.state
            && (1..total_size).contains(&offset)
        {
            self.state = OtaState::Downloading { offset, total_size };
            self.store.update(ATTR_FILE_OFFSET, ZclValue::U32(offset));
            self.build_block_request(offset)
        } else {
            OtaAction::None
        }
    }

    /// Set the block size for image block requests.
    #[inline]
    pub fn set_block_size(&mut self, size: u8) { self.block_size = size.min(MAX_BLOCK_SIZE); }

    /// Set the hardware version for this device (sent in
    /// `QueryNextImageRequest`).
    #[inline]
    pub const fn set_hardware_version(&mut self, hw_version: u16) { self.hardware_version = Some(hw_version); }

    /// Supply a random value in `1..=100` used to apply the `QueryJitter` of
    /// the next Image Notify (ZCL r8 §11.13.3.4). Without one, a notify
    /// is treated as if the device was selected.
    #[inline]
    pub const fn set_notify_random(&mut self, random: u8) { self.notify_random = Some(random); }

    /// Set the `UpgradeServerID` attribute (IEEE address of the OTA server).
    #[inline]
    pub fn set_upgrade_server_id(&mut self, ieee: u64) {
        self.store.update(ATTR_UPGRADE_SERVER_ID, ZclValue::IeeeAddr(ieee));
    }

    /// Build a Query Next Image Request to initiate an OTA check.
    #[inline]
    pub fn start_query(&mut self) -> OtaAction {
        self.state = OtaState::QuerySent;
        self.store.update(ATTR_IMAGE_UPGRADE_STATUS, ZclValue::Enum8(STATUS_NORMAL));
        let hardware_version = self.hardware_version;
        OtaAction::SendQuery(QueryNextImageRequest {
            current_file_version: self.current_version,
            // Bit 0: hardware version present.
            field_control: u8::from(hardware_version.is_some()),
            hardware_version,
            image_type: self.image_type,
            manufacturer_code: self.manufacturer_code,
        })
    }

    /// Get the current OTA state.
    #[inline]
    #[must_use = "the state is only read"]
    pub const fn state(&self) -> OtaState { self.state }

    /// The manufacturer code, image type and file version of the image
    /// being downloaded.
    const fn target_image(&self) -> (u16, u16, u32) { (self.manufacturer_code, self.image_type, self.target_version) }

    /// Get the target firmware version being downloaded.
    #[inline]
    #[must_use = "the version is only read"]
    pub const fn target_version(&self) -> u32 { self.target_version }

    /// Tick the OTA engine (called periodically).
    /// Handles `WaitForData` countdown and resumes download.
    #[inline]
    pub fn tick(&mut self, elapsed_secs: u16) -> OtaAction {
        match self.state {
            OtaState::WaitForData { delay_secs, download_offset, download_total, elapsed } => {
                let new_elapsed = elapsed.saturating_add(u32::from(elapsed_secs));
                if new_elapsed >= delay_secs {
                    // Timer expired — restore Downloading state and retry
                    self.state = OtaState::Downloading { offset: download_offset, total_size: download_total };
                    self.build_block_request(download_offset)
                } else {
                    self.state =
                        OtaState::WaitForData { delay_secs, download_offset, download_total, elapsed: new_elapsed };
                    OtaAction::None
                }
            },
            OtaState::WaitingUpgrade { delay_secs, elapsed } => {
                let new_elapsed = elapsed.saturating_add(u32::from(elapsed_secs));
                if new_elapsed >= delay_secs {
                    self.state = OtaState::Done;
                    OtaAction::ActivateImage
                } else {
                    self.state = OtaState::WaitingUpgrade { delay_secs, elapsed: new_elapsed };
                    OtaAction::None
                }
            },
            OtaState::Done
            | OtaState::Downloading { offset: _, total_size: _ }
            | OtaState::Failed
            | OtaState::Idle
            | OtaState::QuerySent
            | OtaState::Verifying
            | OtaState::WaitingActivate
            | OtaState::WaitingUpgradeCommand => OtaAction::None,
        }
    }

    /// Cross-check a downloaded image header against the Query Next Image
    /// Response that started the download (ZCL r8 §11.4.2, §11.13.6):
    /// manufacturer code, image type, file version and total image size must
    /// match, and when both the header and this device carry a hardware
    /// version it must be within the header's min/max range.
    #[inline]
    #[must_use = "the header is only checked"]
    pub fn validate_image_header(&self, header: &OtaImageHeader) -> bool {
        let hw_ok = match (self.hardware_version, header.min_hardware_version, header.max_hardware_version) {
            (Some(hw), Some(min), Some(max)) => (min..=max).contains(&hw),
            _ => true,
        };
        (header.manufacturer_code, header.image_type, header.file_version) == self.target_image()
            && header.total_image_size == self.target_size
            && hw_ok
    }
}

impl Cluster for OtaCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::OTA_UPGRADE }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> {
        // Client→server commands this cluster generates
        heapless::Vec::from_array([
            CMD_QUERY_NEXT_IMAGE_REQUEST.0,
            CMD_IMAGE_BLOCK_REQUEST.0,
            CMD_UPGRADE_END_REQUEST.0,
        ])
    }

    /// Server→client OTA commands are only acknowledged here: the runtime
    /// processes them with [`OtaCluster::process_server_command`] after
    /// preserving their APS source, and picks up the resulting
    /// [`OtaAction`].
    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, _payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_IMAGE_NOTIFY | CMD_QUERY_NEXT_IMAGE_RESPONSE | CMD_IMAGE_BLOCK_RESPONSE | CMD_UPGRADE_END_RESPONSE => {
                Ok(heapless::Vec::new())
            },
            _ => Err(ZclStatus::UnsupClusterCommand),
        }
    }

    #[inline]
    fn handle_command_from(
        &mut self,
        _src_ieee: Option<u64>,
        cmd_id: CommandId,
        payload: &[u8],
    ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        self.handle_command(cmd_id, payload)
    }

    #[inline]
    fn received_commands(&self) -> heapless::Vec<u8, 32> {
        // Server→client commands this cluster receives
        heapless::Vec::from_array([
            CMD_IMAGE_NOTIFY.0,
            CMD_QUERY_NEXT_IMAGE_RESPONSE.0,
            CMD_IMAGE_BLOCK_RESPONSE.0,
            CMD_UPGRADE_END_RESPONSE.0,
        ])
    }

    /// Resets only the in-memory OTA *transport* conversation state back to
    /// idle — it does not touch image identity (`manufacturer_code`,
    /// `image_type`, `current_version`), the product-configured
    /// `hardware_version`, or any staged/verified image bytes, which live
    /// in the runtime's `FirmwareWriter`/staging storage outside this
    /// cluster. A Zigbee OTA client can always safely restart from a fresh
    /// `QueryNextImageRequest`, so abandoning an in-flight download's
    /// offset bookkeeping here is safe and never erases or writes flash.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        self.state = OtaState::Idle;
        self.target_version = 0;
        self.target_size = 0;
        self.block_size = DEFAULT_BLOCK_SIZE;
        self.store.update(ATTR_IMAGE_UPGRADE_STATUS, ZclValue::Enum8(STATUS_NORMAL));
        self.store.update(ATTR_FILE_OFFSET, ZclValue::U32(u32::MAX));
        self.store.update(ATTR_DOWNLOADED_FILE_VERSION, ZclValue::U32(u32::MAX));
        self.store.update(ATTR_DOWNLOADED_STACK_VERSION, ZclValue::U16(u16::MAX));
    }
}

/// The little-endian `u16` at `offset` of `payload`, if it holds one.
fn le_u16_at(payload: &[u8], offset: usize) -> Option<u16> {
    payload.get(offset..)?.first_chunk().copied().map(u16::from_le_bytes)
}

/// The little-endian `u32` at `offset` of `payload`, if it holds one.
fn le_u32_at(payload: &[u8], offset: usize) -> Option<u32> {
    payload.get(offset..)?.first_chunk().copied().map(u32::from_le_bytes)
}

/// The first `N` bytes of `bytes`, which then start after them.
fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (&chunk, rest) = bytes.split_first_chunk::<N>()?;
    *bytes = rest;
    Some(chunk)
}

/// Copy `bytes` to the start of `buf`; the number of bytes written, 0 (and
/// `buf` unchanged) when it is too small.
fn write(buf: &mut [u8], bytes: &[u8]) -> usize {
    buf.get_mut(..bytes.len()).map_or(0, |dest| {
        dest.copy_from_slice(bytes);
        bytes.len()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clusters::ota_image::OTA_MAGIC;

    const MFR: u16 = 0x1234;
    const TYPE: u16 = 0x0001;

    /// The value of attribute `id` of `cluster`.
    fn attr(cluster: &OtaCluster, id: AttributeId) -> Option<ZclValue> { cluster.attributes().get(id).cloned() }

    /// An Image Block Response carrying `data` at `offset` of version 2.
    fn block(offset: u32, data: &[u8]) -> heapless::Vec<u8, 128> {
        let size = [u8::try_from(data.len()).unwrap_or(u8::MAX)];
        concat(&[
            &[0],
            &MFR.to_le_bytes(),
            &TYPE.to_le_bytes(),
            &2_u32.to_le_bytes(),
            &offset.to_le_bytes(),
            &size,
            data,
        ])
    }

    /// The request of a [`OtaAction::SendBlockRequest`].
    fn block_request(action: OtaAction) -> Option<ImageBlockRequest> {
        if let OtaAction::SendBlockRequest(request) = action { Some(request) } else { None }
    }

    /// `parts` one after another.
    fn concat(parts: &[&[u8]]) -> heapless::Vec<u8, 128> {
        let mut out = heapless::Vec::new();
        for part in parts {
            assert!(out.extend_from_slice(part).is_ok(), "test frame too long");
        }
        out
    }

    /// A client of version 1 downloading version 2 of `size` bytes.
    fn downloading(size: u32) -> OtaCluster {
        let mut cluster = OtaCluster::new(MFR, TYPE, 1);
        assert!(matches!(cluster.start_query(), OtaAction::SendQuery(_)));
        let rsp = concat(&[&[0], &MFR.to_le_bytes(), &TYPE.to_le_bytes(), &2_u32.to_le_bytes(), &size.to_le_bytes()]);
        assert!(matches!(cluster.process_server_command(0x02, &rsp), OtaAction::SendBlockRequest(_)));
        cluster
    }

    /// The status of a [`OtaAction::SendEndRequest`].
    fn end_status(action: &OtaAction) -> Option<u8> {
        if let OtaAction::SendEndRequest(UpgradeEndRequest {
            file_version: _,
            image_type: _,
            manufacturer_code: _,
            status,
        }) = *action
        {
            Some(status)
        } else {
            None
        }
    }

    #[test]
    fn image_header_is_cross_checked_against_query_response() {
        let mut cluster = downloading(1000);
        cluster.set_hardware_version(3);
        let raw = concat(&[
            &OTA_MAGIC.to_le_bytes(),
            &0x0100_u16.to_le_bytes(),
            &68_u16.to_le_bytes(),
            &0x0006_u16.to_le_bytes(), // dest + hw
            &MFR.to_le_bytes(),
            &TYPE.to_le_bytes(),
            &2_u32.to_le_bytes(),
            &[0; 2],  // stack version
            &[0; 32], // header string
            &1000_u32.to_le_bytes(),
            &0x0807_0605_0403_0201_u64.to_le_bytes(),
            &2_u16.to_le_bytes(),
            &4_u16.to_le_bytes(),
            &[0; 2],
        ]);
        let parsed = OtaImageHeader::parse(&raw);
        assert!(matches!(parsed, Ok((_, 68))), "{parsed:?}");
        let Ok((hdr, _)) = parsed else { return };
        assert_eq!(hdr.upgrade_file_destination, Some(0x0807_0605_0403_0201));
        assert_eq!(hdr.min_hardware_version, Some(2));
        assert_eq!(hdr.max_hardware_version, Some(4));
        assert!(cluster.validate_image_header(&hdr));
        let mut wrong_size = hdr.clone();
        wrong_size.total_image_size = 999;
        assert!(!cluster.validate_image_header(&wrong_size));
        let mut wrong_version = hdr.clone();
        wrong_version.file_version = 3;
        assert!(!cluster.validate_image_header(&wrong_version));
        let mut wrong_hardware = hdr;
        wrong_hardware.min_hardware_version = Some(4);
        assert!(!cluster.validate_image_header(&wrong_hardware));
    }

    #[test]
    fn image_notify_honours_jitter_state_and_length() {
        let mut cluster = OtaCluster::new(MFR, TYPE, 1);
        // Jitter 0 or > 100 and truncated payloads are malformed.
        assert!(matches!(cluster.process_server_command(0, &[0]), OtaAction::None));
        assert!(matches!(cluster.process_server_command(0, &[0, 0]), OtaAction::None));
        assert!(matches!(cluster.process_server_command(0, &[0, 101]), OtaAction::None));
        assert!(matches!(cluster.process_server_command(0, &[1, 50, 0x34]), OtaAction::None));
        assert!(matches!(cluster.process_server_command(0, &[4, 50]), OtaAction::None));
        // Random value above the jitter: not selected (value is consumed).
        cluster.set_notify_random(60);
        assert!(matches!(cluster.process_server_command(0, &[0, 50]), OtaAction::None));
        cluster.set_notify_random(50);
        assert!(matches!(cluster.process_server_command(0, &[0, 50]), OtaAction::SendQuery(_)));
        // Ignored while a transfer is in progress.
        assert!(matches!(cluster.process_server_command(0, &[0, 100]), OtaAction::None));
        assert_eq!(cluster.state(), OtaState::QuerySent);
    }

    #[test]
    fn oversized_block_aborts_instead_of_leaving_a_hole() {
        // Larger than the 64-byte buffer.
        let mut too_large = downloading(1000);
        let too_large_action = too_large.process_server_command(0x05, &block(0, &[7; 80]));
        assert_eq!(end_status(&too_large_action), Some(status_byte(ZclStatus::Abort)), "{too_large_action:?}");
        assert_eq!(too_large.state(), OtaState::Failed);
        // Fits the buffer but exceeds the requested MaxDataSize.
        let mut above_max = downloading(1000);
        above_max.set_block_size(32);
        let action = above_max.process_server_command(0x05, &block(0, &[7; 40]));
        assert_eq!(end_status(&action), Some(status_byte(ZclStatus::Abort)), "{action:?}");
        assert_eq!(attr(&above_max, ATTR_FILE_OFFSET), Some(ZclValue::U32(0)));
        assert!(ParsedBlockResponse::parse(&block(0, &[0; 65])).is_none());
    }

    #[test]
    fn read_only_attributes_are_updated_internally() {
        let mut cluster = downloading(1000);
        assert_eq!(attr(&cluster, ATTR_IMAGE_UPGRADE_STATUS), Some(ZclValue::Enum8(STATUS_DOWNLOAD_IN_PROGRESS)));
        assert_eq!(attr(&cluster, ATTR_FILE_OFFSET), Some(ZclValue::U32(0)));
        assert!(matches!(cluster.process_server_command(0x05, &block(0, &[1; 10])), OtaAction::WriteBlock {
            data:   _,
            offset: 0,
        }));
        assert_eq!(attr(&cluster, ATTR_FILE_OFFSET), Some(ZclValue::U32(10)));
        cluster.set_upgrade_server_id(0x0011_2233_4455_6677);
        assert_eq!(attr(&cluster, ATTR_UPGRADE_SERVER_ID), Some(ZclValue::IeeeAddr(0x0011_2233_4455_6677)));
        // WAIT_FOR_DATA updates MinimumBlockPeriod.
        let wait = [0x97, 0, 0, 0, 0, 5, 0, 0, 0, 250, 0];
        assert!(matches!(cluster.process_server_command(0x05, &wait), OtaAction::Wait(5)));
        assert_eq!(attr(&cluster, ATTR_MIN_BLOCK_PERIOD), Some(ZclValue::U16(250)));
    }

    #[test]
    fn request_serializers_never_panic_on_small_buffers() {
        let cluster = downloading(1000);
        let request = block_request(cluster.next_block_request());
        assert!(request.is_some());
        let mut buf = [0_u8; 32];
        if let Some(req) = request {
            let full = req.serialize(&mut buf);
            assert_eq!(full, 14);
            for cap in 0..full {
                assert_eq!(buf.get_mut(..cap).map(|small| req.serialize(small)), Some(0));
            }
        }
        let end = UpgradeEndRequest {
            file_version:      2,
            image_type:        TYPE,
            manufacturer_code: MFR,
            status:            0,
        };
        let full = end.serialize(&mut buf);
        assert_eq!(full, 9);
        for cap in 0..full {
            assert_eq!(buf.get_mut(..cap).map(|small| end.serialize(small)), Some(0));
        }
    }

    #[test]
    fn resume_download_requests_the_saved_offset_once() {
        let mut cluster = downloading(1000);
        assert_eq!(block_request(cluster.resume_download(480)).map(|req| req.file_offset), Some(480));
        assert_eq!(cluster.state(), OtaState::Downloading { offset: 480, total_size: 1000 });
        assert_eq!(attr(&cluster, ATTR_FILE_OFFSET), Some(ZclValue::U32(480)));
        // The next block must continue at the resumed offset.
        assert!(matches!(cluster.process_server_command(0x05, &block(480, &[1; 10])), OtaAction::WriteBlock {
            data:   _,
            offset: 480,
        }));
        // Only a fresh download can be moved, and only inside the image.
        assert!(matches!(cluster.resume_download(100), OtaAction::None));
        let mut fresh = downloading(1000);
        assert!(matches!(fresh.resume_download(0), OtaAction::None));
        assert!(matches!(fresh.resume_download(1000), OtaAction::None));
        let mut idle = OtaCluster::new(MFR, TYPE, 1);
        assert!(matches!(idle.resume_download(10), OtaAction::None));
        assert_eq!(idle.state(), OtaState::Idle);
    }
}
