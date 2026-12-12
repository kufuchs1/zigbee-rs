//! Factory device-information page (`DEVINFO`) and the manufacturing
//! tokens of the user-data page (`USERDATA`).
//!
//! The offsets used here are the same on xG21, xG22 and xG24 (GSDK 4.5.0
//! `efr32mg2{1,2,4}_devinfo.h`, `offsetof` dumps;
//! `sl_token_manufacturing_series_2.h`).

use core::{array, ptr};

/// The device-information page (`DEVINFO_BASE`).
const DEVINFO_BASE: u32 = 0x0FE0_8000;
/// `DEVINFO.EUI64L`: the low word of the factory EUI-64.
const EUI64L: Info = Info(DEVINFO_BASE.strict_add(0x048));
/// `DEVINFO.EUI64H`: the high word of the factory EUI-64.
const EUI64H: Info = Info(DEVINFO_BASE.strict_add(0x04C));
/// `DEVINFO.MODULEINFO` (Silicon Labs modules only; erased on bare chips).
const MODULEINFO: Info = Info(DEVINFO_BASE.strict_add(0x14C));
/// `DEVINFO.MODXOCAL`: the module's HFXO tuning.
const MODXOCAL: Info = Info(DEVINFO_BASE.strict_add(0x150));
/// `MODULEINFO.HFXOCALVAL`: 0 = `MODXOCAL` is valid.
const MODULEINFO_HFXOCALVAL: u32 = 1 << 19;

/// User-data page (`USERDATA_BASE`), where the manufacturing tokens live.
const USERDATA_BASE: u32 = 0x0FE0_0000;
/// `MFG_CUSTOM_EUI_64` (`USERDATA_TOKENS | 0x002`, 8 bytes).
const MFG_CUSTOM_EUI_64: Info = Info(USERDATA_BASE.strict_add(0x002));
/// Silicon Labs manufacturing token `MFG_CTUNE` (GSDK `USERDATA_BASE +
/// 0x100`, `sl_device_init_hfxo_s2.c`).
const MFG_CTUNE: Info = Info(USERDATA_BASE.strict_add(0x100));
/// `MFG_MANUF_ID` (`USERDATA_TOKENS | 0x030`, 2 bytes).
const MFG_MANUF_ID: Info = Info(USERDATA_BASE.strict_add(0x030));
/// `MFG_PHY_CONFIG` (`USERDATA_TOKENS | 0x034`, 2 bytes).
const MFG_PHY_CONFIG: Info = Info(USERDATA_BASE.strict_add(0x034));

/// Where the HFXO CTUNE came from ([`hfxo_ctune`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CtuneSource {
    /// The board crate's default.
    BoardDefault,
    /// `MFG_CTUNE` token in the user-data page.
    MfgToken,
    /// `DEVINFO.MODXOCAL` (module calibration).
    Module,
}

/// A two-byte manufacturing token of the user-data page, read raw by
/// [`mfg_token`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MfgToken {
    /// `MFG_CTUNE` (`USERDATA_TOKENS | 0x100`).
    Ctune,
    /// `MFG_MANUF_ID` (`USERDATA_TOKENS | 0x030`).
    ManufacturerId,
    /// `MFG_PHY_CONFIG` (`USERDATA_TOKENS | 0x034`).
    PhyConfig,
}

/// Where the IEEE address came from ([`ieee_address`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EuiSource {
    /// `MFG_CUSTOM_EUI_64` token in the user-data page.
    CustomToken,
    /// Factory `DEVINFO.EUI64`.
    Devinfo,
}

/// An address in the `DEVINFO` or `USERDATA` page: always-readable,
/// memory-mapped flash that the program never writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Info(u32);

impl Info {
    /// The `N` bytes from this address on (volatile byte reads).
    fn bytes<const N: usize>(self) -> [u8; N] {
        let first = ptr::with_exposed_provenance::<u8>(self.0.saturating_cast());
        array::from_fn(|index| {
            // SAFETY: the tokens read this way lie inside their page, which
            // is always readable (see `Info`).
            unsafe { first.wrapping_add(index).read_volatile() }
        })
    }

    /// The half-word at this address (volatile read).
    fn half_word(self) -> u16 {
        let address = ptr::with_exposed_provenance::<u16>(self.0.saturating_cast());
        // SAFETY: an aligned half-word of an always-readable page (see
        // `Info`).
        unsafe { address.read_volatile() }
    }

    /// The word at this address (volatile read).
    fn word(self) -> u32 {
        let address = ptr::with_exposed_provenance::<u32>(self.0.saturating_cast());
        // SAFETY: an aligned word of an always-readable page (see `Info`).
        unsafe { address.read_volatile() }
    }
}

/// Factory EUI-64 in IEEE 802.15.4 over-the-air (little-endian) byte order:
/// `EUI64L` bytes first, then `EUI64H`.
#[inline]
#[must_use = "the address is only read"]
pub fn eui64() -> [u8; 8] { eui64_from_words(EUI64L.word(), EUI64H.word()) }

/// The `MFG_CUSTOM_EUI_64` manufacturing token, if programmed (not all
/// `0xFF`), in the same over-the-air byte order as [`eui64`] (GSDK copies
/// the 8 token bytes verbatim into the `EmberEUI64`).
#[inline]
#[must_use = "the token is only read"]
pub fn mfg_custom_eui64() -> Option<[u8; 8]> { custom_eui64_from_token(MFG_CUSTOM_EUI_64.bytes()) }

/// The node's IEEE address with GSDK's precedence.
///
/// As `EmberZNet`'s `TOKEN_MFG_EUI_64` (`sl_token_manufacturing.c`): the
/// `MFG_CUSTOM_EUI_64` token when it is not all `0xFF`, else the factory
/// `DEVINFO` EUI-64. A stick that leaves the factory with a custom EUI keeps
/// the coordinator IEEE of its stock `EmberZNet` firmware.
#[inline]
#[must_use = "the address is only read"]
pub fn ieee_address() -> ([u8; 8], EuiSource) {
    mfg_custom_eui64().map_or_else(|| (eui64(), EuiSource::Devinfo), |custom| (custom, EuiSource::CustomToken))
}

/// Board HFXO tuning stored by the manufacturer in the `MFG_CTUNE` token,
/// if programmed.
///
/// An erased token (`0xFFFF`) or a value that does not fit the 8-bit
/// `CTUNEXIANA` field yields `None` (GSDK would truncate it).
#[inline]
#[must_use = "the token is only read"]
pub fn mfg_ctune() -> Option<u8> { ctune_from_token(MFG_CTUNE.half_word()) }

/// The two bytes of the manufacturing token `token` as they are stored
/// (`0xFF 0xFF` when erased), the way `EmberZNet`'s `getMfgToken` reports
/// them.
#[inline]
#[must_use = "the token is only read"]
pub fn mfg_token(token: MfgToken) -> [u8; 2] {
    match token {
        MfgToken::Ctune => MFG_CTUNE.bytes(),
        MfgToken::ManufacturerId => MFG_MANUF_ID.bytes(),
        MfgToken::PhyConfig => MFG_PHY_CONFIG.bytes(),
    }
}

/// The module calibration `DEVINFO.MODXOCAL.HFXOCTUNEXIANA`, when
/// `MODULEINFO.HFXOCALVAL` marks it valid (Silicon Labs modules; erased on
/// bare chips such as the BRD4187A and EK2703A dies).
#[inline]
#[must_use = "the calibration is only read"]
pub fn module_ctune() -> Option<u8> { module_ctune_from_words(MODULEINFO.word(), MODXOCAL.word()) }

/// HFXO CTUNE (`CTUNEXIANA`) with GSDK's precedence
/// (`sl_device_init_hfxo_s2.c`): the module calibration, then the
/// `MFG_CTUNE` token, then `board_default`.
#[inline]
#[must_use = "the tuning is only read"]
pub fn hfxo_ctune(board_default: u16) -> (u16, CtuneSource) { select_ctune(module_ctune(), mfg_ctune(), board_default) }

/// The CTUNE of [`hfxo_ctune`] from the module calibration, the token and
/// the board's default.
pub(crate) const fn select_ctune(module: Option<u8>, token: Option<u8>, board_default: u16) -> (u16, CtuneSource) {
    match (module, token) {
        (Some(value), _) => (u16::from(value), CtuneSource::Module),
        (None, Some(value)) => (u16::from(value), CtuneSource::MfgToken),
        (None, None) => (board_default, CtuneSource::BoardDefault),
    }
}

/// The module calibration of [`module_ctune`] from the `MODULEINFO` and
/// `MODXOCAL` words.
pub(crate) const fn module_ctune_from_words(moduleinfo: u32, modxocal: u32) -> Option<u8> {
    if moduleinfo & MODULEINFO_HFXOCALVAL == 0 { Some(modxocal.truncate()) } else { None }
}

/// The CTUNE of [`mfg_ctune`] from the raw token.
pub(crate) const fn ctune_from_token(raw: u16) -> Option<u8> {
    if raw <= u16::from(u8::MAX) { Some(raw.truncate()) } else { None }
}

/// The EUI-64 of [`mfg_custom_eui64`] from the token's bytes: `None` when
/// all of them are erased.
pub(crate) const fn custom_eui64_from_token(token: [u8; 8]) -> Option<[u8; 8]> {
    if u64::from_le_bytes(token) == u64::MAX { None } else { Some(token) }
}

/// The EUI-64 of [`eui64`] from the `EUI64L` and `EUI64H` words.
pub(crate) const fn eui64_from_words(lo: u32, hi: u32) -> [u8; 8] {
    let low = lo.to_le_bytes();
    let high = hi.to_le_bytes();
    [low[0], low[1], low[2], low[3], high[0], high[1], high[2], high[3]]
}

#[cfg(test)]
mod tests {
    use super::{
        CtuneSource,
        ctune_from_token,
        custom_eui64_from_token,
        eui64_from_words,
        module_ctune_from_words,
        select_ctune,
    };

    #[test]
    fn mfg_ctune_rejects_erased_and_out_of_range_tokens() {
        assert_eq!(ctune_from_token(0xFFFF), None);
        assert_eq!(ctune_from_token(0x0100), None);
        assert_eq!(ctune_from_token(133), Some(133));
        assert_eq!(ctune_from_token(0), Some(0));
    }

    #[test]
    fn ctune_precedence_follows_gsdk() {
        // Erased DEVINFO module fields (the BRD4187A and EK2703A dies:
        // MODULEINFO and MODXOCAL read 0xFFFFFFFF) are not a calibration.
        assert_eq!(module_ctune_from_words(0xFFFF_FFFF, 0xFFFF_FFFF), None);
        assert_eq!(module_ctune_from_words(0xFFF7_FFFF, 0x007F_7A78), Some(0x78));
        assert_eq!(select_ctune(Some(0x78), Some(133), 100), (0x78, CtuneSource::Module));
        assert_eq!(select_ctune(None, Some(133), 100), (133, CtuneSource::MfgToken));
        assert_eq!(select_ctune(None, None, 100), (100, CtuneSource::BoardDefault));
    }

    #[test]
    fn custom_eui_token_wins_unless_erased() {
        assert_eq!(custom_eui64_from_token([0xFF; 8]), None);
        let custom = [0x0C, 0x0B, 0x0A, 0xFE, 0xFF, 0xE8, 0xE8, 0xB0];
        assert_eq!(custom_eui64_from_token(custom), Some(custom));
        // Partially programmed is still programmed (GSDK compares all 8).
        let partial = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
        assert_eq!(custom_eui64_from_token(partial), Some(partial));
        // Any single programmed byte counts.
        for programmed in 0..8 {
            let mut token = [0xFF; 8];
            if let Some(byte) = token.get_mut(programmed) {
                *byte = 0xFE;
            }
            assert_eq!(custom_eui64_from_token(token), Some(token));
        }
    }

    #[test]
    fn eui64_is_little_endian_low_word_first() {
        // EUI64H:EUI64L = 0x588E81FF:FE0D0E0F (illustrative value).
        assert_eq!(eui64_from_words(0xFE0D_0E0F, 0x588E_81FF), [0x0F, 0x0E, 0x0D, 0xFE, 0xFF, 0x81, 0x8E, 0x58]);
    }
}
