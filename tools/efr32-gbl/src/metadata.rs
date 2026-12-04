//! The Nabu Casa metadata record: JSON that `universal-silabs-flasher` and
//! the web flashers built on it read from a GBL's metadata record.
//!
//! Version 2 of the format, the newest every released flasher (0.0.x to
//! 1.3) accepts: newer versions are refused (0.x) or ignored with a warning
//! (1.x). The keys are written sorted, with Python's `json.dumps` separators,
//! as `silabs-firmware-builder` writes them, and only keys the flashers know,
//! so they warn about none.

use crate::failure::GblError;
use alloc::{format, string::String};
use core::fmt::Write as _;

/// The metadata version written.
pub const NABUCASA_METADATA_VERSION: u32 = 2;

/// The fields of a Nabu Casa metadata record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NabuCasa<'text> {
    /// The UART rate the firmware talks at.
    pub baudrate:     u32,
    /// The `EmberZNet` version the firmware reports (`7.4.5.0` style); flashers
    /// compare it with the running firmware's.
    pub ezsp_version: Option<&'text str>,
    /// The firmware type (`zigbee_ncp`, `ot_rcp`, ...).
    pub fw_type:      &'text str,
    /// The variant (`sw_flow`, `hw_flow`, ...).
    pub fw_variant:   Option<&'text str>,
}

impl<'text> NabuCasa<'text> {
    /// A record of firmware type `fw_type` at `baudrate`.
    #[inline]
    #[must_use = "it only builds the record"]
    pub const fn new(fw_type: &'text str, baudrate: u32) -> Self {
        Self { baudrate, ezsp_version: None, fw_type, fw_variant: None }
    }

    /// The JSON text of the record.
    ///
    /// # Errors
    ///
    /// A text field that would need escaping in JSON: only printable ASCII
    /// without quotes and backslashes is written.
    #[inline]
    pub fn to_json(&self) -> Result<String, GblError> {
        let mut out = format!("{{\"baudrate\": {}", self.baudrate);
        let fields =
            [("ezsp_version", self.ezsp_version), ("fw_type", Some(self.fw_type)), ("fw_variant", self.fw_variant)];
        for (key, value) in fields {
            let Some(text) = value else { continue };
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\') {
                return Err(GblError::Layout(format!("metadata {key} {text:?} is not plain printable ASCII")));
            }
            write!(out, ", \"{key}\": \"{text}\"").map_err(|_error| GblError::Layout("metadata text".into()))?;
        }
        write!(out, ", \"metadata_version\": {NABUCASA_METADATA_VERSION}}}")
            .map_err(|_error| GblError::Layout("metadata text".into()))?;
        Ok(out)
    }

    /// This record with `EmberZNet` version `ezsp_version`.
    #[inline]
    #[must_use = "it returns a new record"]
    pub const fn with_ezsp_version(self, ezsp_version: &'text str) -> Self {
        Self { ezsp_version: Some(ezsp_version), ..self }
    }

    /// This record with variant `fw_variant`.
    #[inline]
    #[must_use = "it returns a new record"]
    pub const fn with_fw_variant(self, fw_variant: &'text str) -> Self { Self { fw_variant: Some(fw_variant), ..self } }
}

#[cfg(test)]
mod tests {
    use super::NabuCasa;
    use crate::failure::GblError;

    #[test]
    fn sorted_keys_with_python_separators() {
        let json = assert_ok!(
            NabuCasa::new("zigbee_ncp", 115_200).with_fw_variant("sw_flow").with_ezsp_version("0.1.0.0").to_json()
        );
        assert_eq!(
            json,
            r#"{"baudrate": 115200, "ezsp_version": "0.1.0.0", "fw_type": "zigbee_ncp", "fw_variant": "sw_flow", "metadata_version": 2}"#
        );
        assert_eq!(
            assert_ok!(NabuCasa::new("zigbee_ncp", 460_800).to_json()),
            r#"{"baudrate": 460800, "fw_type": "zigbee_ncp", "metadata_version": 2}"#
        );
    }

    #[test]
    fn text_that_needs_escaping_is_refused() {
        assert!(matches!(NabuCasa::new("zigbee\"ncp", 115_200).to_json(), Err(GblError::Layout(_))), "refused");
        assert!(
            matches!(NabuCasa::new("zigbee_ncp", 115_200).with_fw_variant("a\\b").to_json(), Err(GblError::Layout(_))),
            "refused"
        );
        assert!(
            matches!(NabuCasa::new("zigbee_ncp", 115_200).with_ezsp_version("").to_json(), Err(GblError::Layout(_))),
            "refused"
        );
        assert!(matches!(NabuCasa::new("zigbee ncp", 115_200).to_json(), Err(GblError::Layout(_))), "refused");
    }
}
