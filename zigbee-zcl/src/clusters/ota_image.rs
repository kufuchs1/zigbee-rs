//! Zigbee OTA image file format parser.
//!
//! Parses the OTA Upgrade Image file header (ZCL spec Table 11-2).
//! The header precedes the actual firmware payload in the OTA file.

use core::str;

/// OTA upgrade file magic number (0x0BEEF11E).
pub const OTA_MAGIC: u32 = 0x0BEE_F11E;

/// Minimum OTA header size (no optional fields).
pub const OTA_HEADER_MIN_SIZE: usize = 56;

/// The header version this parser reads (ZCL 7+).
const OTA_HEADER_VERSION: u16 = 0x0100;

/// Header field control bit 0: security credential version present.
const FIELD_CONTROL_SECURITY_CREDENTIAL: u16 = 0x01;
/// Header field control bit 1: Upgrade File Destination present.
const FIELD_CONTROL_DEVICE_SPECIFIC: u16 = 0x02;
/// Header field control bit 2: hardware version range present.
const FIELD_CONTROL_HARDWARE_VERSIONS: u16 = 0x04;

/// Size of a sub-element header: tag(2) + length(4).
const SUB_ELEMENT_HEADER_SIZE: usize = 6;

/// OTA file header field control bits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OtaHeaderFieldControl {
    /// Device-specific file (8-byte Upgrade File Destination present).
    pub device_specific:     bool,
    /// Hardware version range present.
    pub hardware_versions:   bool,
    /// Security credential version present.
    pub security_credential: bool,
}

impl OtaHeaderFieldControl {
    /// The field control bits of the header field control word `val`.
    #[inline]
    #[must_use = "the field control is only decoded"]
    pub const fn from_u16(val: u16) -> Self {
        Self {
            device_specific:     (val & FIELD_CONTROL_DEVICE_SPECIFIC) != 0,
            hardware_versions:   (val & FIELD_CONTROL_HARDWARE_VERSIONS) != 0,
            security_credential: (val & FIELD_CONTROL_SECURITY_CREDENTIAL) != 0,
        }
    }

    /// The header field control word of these bits.
    #[inline]
    #[must_use = "the field control is only encoded"]
    pub const fn to_u16(self) -> u16 {
        let mut val = 0_u16;
        if self.security_credential {
            val |= FIELD_CONTROL_SECURITY_CREDENTIAL;
        }
        if self.device_specific {
            val |= FIELD_CONTROL_DEVICE_SPECIFIC;
        }
        if self.hardware_versions {
            val |= FIELD_CONTROL_HARDWARE_VERSIONS;
        }
        val
    }
}

/// Parsed OTA upgrade image header.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `clusters::ota_image::OtaImageHeader`; the rename belongs to the \
              integration step"
)]
pub struct OtaImageHeader {
    /// Header field control.
    pub field_control: OtaHeaderFieldControl,
    /// File version (new firmware version).
    pub file_version: u32,
    /// Total header length in bytes.
    pub header_length: u16,
    /// Header string (up to 32 bytes, UTF-8).
    pub header_string: [u8; 32],
    /// Header version (0x0100 for ZCL 7+).
    pub header_version: u16,
    /// Image type (manufacturer-specific).
    pub image_type: u16,
    /// Magic number (must be 0x0BEEF11E).
    pub magic: u32,
    /// Manufacturer code.
    pub manufacturer_code: u16,
    /// Maximum hardware version (if `field_control` bit 2 set).
    pub max_hardware_version: Option<u16>,
    /// Minimum hardware version (if `field_control` bit 2 set).
    pub min_hardware_version: Option<u16>,
    /// Security credential version (if `field_control` bit 0 set).
    pub security_credential_version: Option<u8>,
    /// Zigbee stack version.
    pub stack_version: u16,
    /// Total image size (header + payload + optional elements).
    pub total_image_size: u32,
    /// Upgrade File Destination IEEE address (if `field_control` bit 1 set).
    pub upgrade_file_destination: Option<u64>,
}

/// OTA image sub-element tag IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
#[non_exhaustive]
pub enum OtaTagId {
    /// ECDSA signing certificate.
    EcdsaCert      = 0x0001,
    /// ECDSA signature.
    EcdsaSignature = 0x0002,
    /// Image integrity code (hash).
    ImageIntegrity = 0x0003,
    /// Picture data.
    PictureData    = 0x0004,
    /// Unknown/vendor-specific tag.
    Unknown        = 0xFFFF,
    /// Upgrade image (the actual firmware binary).
    UpgradeImage   = 0x0000,
}

impl OtaTagId {
    /// The tag of sub-element tag ID `val`; [`Self::Unknown`] for a tag this
    /// parser does not know.
    #[inline]
    #[must_use = "the tag is only decoded"]
    pub const fn from_u16(val: u16) -> Self {
        match val {
            0x0000 => Self::UpgradeImage,
            0x0001 => Self::EcdsaCert,
            0x0002 => Self::EcdsaSignature,
            0x0003 => Self::ImageIntegrity,
            0x0004 => Self::PictureData,
            _ => Self::Unknown,
        }
    }
}

/// A parsed sub-element header.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct OtaSubElement {
    /// Length of the sub-element data.
    pub length: u32,
    /// Tag identifying the sub-element type.
    pub tag:    OtaTagId,
}

/// Errors from OTA image parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-tests names `clusters::ota_image::OtaImageError`; the rename belongs to the integration step"
)]
pub enum OtaImageError {
    /// Header length field doesn't match actual data.
    BadHeaderLength,
    /// Invalid magic number.
    BadMagic,
    /// Image size exceeds available space.
    ImageTooLarge,
    /// Data too short for header.
    TooShort,
    /// Unsupported header version.
    UnsupportedVersion,
}

impl OtaImageHeader {
    /// Get the header string as a UTF-8 str (trimmed of null bytes).
    #[inline]
    #[must_use = "the header string is only read"]
    pub fn header_string_str(&self) -> &str {
        let text = self.header_string.split(|&byte| byte == 0).next().unwrap_or_default();
        str::from_utf8(text).unwrap_or("")
    }

    /// Parse an OTA image header from raw bytes.
    ///
    /// Returns the parsed header and the number of bytes consumed.
    ///
    /// # Errors
    ///
    /// [`OtaImageError::TooShort`] when `data` ends inside the header,
    /// [`OtaImageError::BadMagic`] and [`OtaImageError::UnsupportedVersion`]
    /// for a file that is not a ZCL 7+ OTA image, and
    /// [`OtaImageError::BadHeaderLength`] when the header length does not
    /// cover the optional fields.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<(Self, usize), OtaImageError> {
        if data.len() < OTA_HEADER_MIN_SIZE {
            return Err(OtaImageError::TooShort);
        }
        let mut rest = data;

        let magic = u32::from_le_bytes(take(&mut rest)?);
        if magic != OTA_MAGIC {
            return Err(OtaImageError::BadMagic);
        }

        let header_version = u16::from_le_bytes(take(&mut rest)?);
        if header_version != OTA_HEADER_VERSION {
            return Err(OtaImageError::UnsupportedVersion);
        }

        let header_length = u16::from_le_bytes(take(&mut rest)?);
        let field_control = OtaHeaderFieldControl::from_u16(u16::from_le_bytes(take(&mut rest)?));
        let manufacturer_code = u16::from_le_bytes(take(&mut rest)?);
        let image_type = u16::from_le_bytes(take(&mut rest)?);
        let file_version = u32::from_le_bytes(take(&mut rest)?);
        let stack_version = u16::from_le_bytes(take(&mut rest)?);
        let header_string = take(&mut rest)?;
        let total_image_size = u32::from_le_bytes(take(&mut rest)?);

        // Table 11-2: the optional fields follow in field-control bit order —
        // credential version (bit 0), destination (bit 1), HW versions (bit 2).
        let security_credential_version =
            if field_control.security_credential { Some(u8::from_le_bytes(take(&mut rest)?)) } else { None };
        let upgrade_file_destination =
            if field_control.device_specific { Some(u64::from_le_bytes(take(&mut rest)?)) } else { None };
        let (min_hardware_version, max_hardware_version) = if field_control.hardware_versions {
            let min_hw = u16::from_le_bytes(take(&mut rest)?);
            let max_hw = u16::from_le_bytes(take(&mut rest)?);
            (Some(min_hw), Some(max_hw))
        } else {
            (None, None)
        };

        let consumed = data.len().saturating_sub(rest.len());
        if usize::from(header_length) < consumed {
            return Err(OtaImageError::BadHeaderLength);
        }

        Ok((
            Self {
                field_control,
                file_version,
                header_length,
                header_string,
                header_version,
                image_type,
                magic,
                manufacturer_code,
                max_hardware_version,
                min_hardware_version,
                security_credential_version,
                stack_version,
                total_image_size,
                upgrade_file_destination,
            },
            usize::from(header_length),
        ))
    }

    /// The size of the payload data (total - header).
    #[inline]
    #[must_use = "the payload size is only computed"]
    pub fn payload_size(&self) -> u32 { self.total_image_size.saturating_sub(u32::from(self.header_length)) }
}

impl OtaSubElement {
    /// Parse a sub-element header from raw bytes.
    ///
    /// Returns the parsed sub-element and bytes consumed (6 = tag(2) +
    /// length(4)).
    ///
    /// # Errors
    ///
    /// [`OtaImageError::TooShort`] when `data` is shorter than a sub-element
    /// header.
    #[inline]
    pub fn parse(data: &[u8]) -> Result<(Self, usize), OtaImageError> {
        let mut rest = data;
        let tag = OtaTagId::from_u16(u16::from_le_bytes(take(&mut rest)?));
        let length = u32::from_le_bytes(take(&mut rest)?);
        Ok((Self { length, tag }, SUB_ELEMENT_HEADER_SIZE))
    }
}

/// The first `N` bytes of `bytes`, which then start after them.
fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], OtaImageError> {
    let (&chunk, rest) = bytes.split_first_chunk::<N>().ok_or(OtaImageError::TooShort)?;
    *bytes = rest;
    Ok(chunk)
}
