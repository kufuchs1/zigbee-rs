//! GPDF (Green Power Device Frame) parsing and building.
//!
//! A GPDF is an IEEE 802.15.4 data frame whose MAC payload starts with a
//! NWK Frame Control field carrying protocol version 3 (GP spec A.1.4.1).
//! [`parse`] operates on that MAC payload (MSDU). The MAC sequence number
//! and, for `ApplicationID` 0b010, the MAC source IEEE address come from the
//! MAC layer.

use crate::{
    Error,
    Result,
    codec::{Reader, Writer},
    types::{ApplicationId, GpdId, IeeeAddress, SecurityLevel},
};

/// NWK protocol version carried by every GPDF.
pub const GP_PROTOCOL_VERSION: u8 = 3;
/// MIC length used by security levels 0b10 and 0b11.
pub const MIC_LEN: usize = 4;
/// Largest GPD `CommandID` + payload length that fits a GPDF with full
/// security and a minimal MAC header (127 − 7 MAC − 2 FCS − 14 NWK/MIC).
pub const MAX_GPD_PAYLOAD: usize = 104;
/// Largest NWK-part GPDF built by [`build_gpdf`](crate::security::build_gpdf).
pub const MAX_GPDF_NWK_LEN: usize = 1 + 1 + 4 + 4 + MAX_GPD_PAYLOAD + MIC_LEN;
/// Length of the MAC header written by [`write_mac_header`].
pub const GPD_MAC_HEADER_LEN: usize = 7;
/// Position of the protocol version in the NWK Frame Control field.
const PROTOCOL_VERSION_SHIFT: u8 = 2;
/// Position of the security level in the Extended NWK Frame Control field.
const SECURITY_LEVEL_SHIFT: u8 = 3;
/// Position of the destination addressing mode in the MAC Frame Control.
const MAC_DST_MODE_SHIFT: u16 = 10;
/// Position of the source addressing mode in the MAC Frame Control.
const MAC_SRC_MODE_SHIFT: u16 = 14;

/// GPDF frame type (NWK FC bits 0-1 with protocol version 3).
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[non_exhaustive]
pub enum Kind {
    /// Data frame.
    Data,
    /// Maintenance frame.
    Maintenance,
}

/// Decoded GPDF header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the flags are the one-bit sub-fields of the (Extended) NWK Frame Control, which zigbee-runtime and the \
              sink read by name"
)]
pub struct GpdfHeader {
    /// `ApplicationID`.
    pub app_id:             ApplicationId,
    /// Auto-Commissioning sub-field (1 = GPD does not implement Commissioning).
    pub auto_commissioning: bool,
    /// Whether the Extended NWK Frame Control field is present.
    pub ext_present:        bool,
    /// Security frame counter (0 when not present).
    pub frame_counter:      u32,
    /// Frame type.
    pub frame_type:         Kind,
    /// GPD identity, if carried by the frame.
    pub gpd_id:             Option<GpdId>,
    /// `SecurityKey` sub-field (1 = individual key).
    pub individual_key:     bool,
    /// `RxAfterTx` sub-field.
    pub rx_after_tx:        bool,
    /// Security level.
    pub security_level:     SecurityLevel,
    /// Direction sub-field (true = GPP → GPD).
    pub to_gpd:             bool,
}

/// A parsed GPDF borrowing from the receive buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Gpdf<'frame> {
    /// Header fields.
    pub header:     GpdfHeader,
    /// MAC sequence number of the frame.
    pub mac_seq:    u8,
    /// MIC, for protected frames.
    pub mic:        Option<[u8; MIC_LEN]>,
    /// GPD `CommandID` and payload (ciphertext for security level 0b11).
    pub payload:    &'frame [u8],
    /// NWK FC .. frame counter, as received (the CCM* header for levels 2/3).
    pub raw_header: &'frame [u8],
}

impl Gpdf<'_> {
    /// GPD `CommandID` if the payload is in the clear (level < 0b11).
    #[inline]
    #[must_use = "the command identifier is only read"]
    pub const fn clear_command_id(&self) -> Option<u8> {
        if self.header.security_level == SecurityLevel::Encrypted { None } else { self.payload.first().copied() }
    }
}

/// Parameters for building an outgoing GPDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    clippy::struct_excessive_bools,
    reason = "zigbee-runtime and kufuchs1/pmg24_rust build the parameters with struct literals; the flags are the \
              one-bit sub-fields of the (Extended) NWK Frame Control"
)]
pub struct GpdfParams {
    /// Auto-Commissioning sub-field.
    pub auto_commissioning: bool,
    /// Security frame counter (protected levels only).
    pub frame_counter:      u32,
    /// Frame type.
    pub frame_type:         Kind,
    /// `SecurityKey` sub-field.
    pub individual_key:     bool,
    /// `RxAfterTx` sub-field.
    pub rx_after_tx:        bool,
    /// Security level (0b00, 0b10 or 0b11).
    pub security_level:     SecurityLevel,
    /// GPD `SrcID` (`ApplicationID` 0b000 only; IEEE GPDs are not built here).
    /// `None` omits the `SrcID` (maintenance frames).
    pub src_id:             Option<u32>,
    /// Direction (true = GPP → GPD).
    pub to_gpd:             bool,
}

impl GpdfParams {
    /// The NWK FC and Extended NWK FC bytes.
    #[inline]
    #[must_use = "the control bytes are only computed"]
    pub const fn control_bytes(&self) -> (u8, Option<u8>) {
        let ext = self.needs_ext();
        let frame_type = match self.frame_type {
            Kind::Data => 0,
            Kind::Maintenance => 1,
        };
        let fc = frame_type
            | (GP_PROTOCOL_VERSION << PROTOCOL_VERSION_SHIFT)
            | if self.auto_commissioning { 0x40 } else { 0 }
            | if ext { 0x80 } else { 0 };
        // ApplicationID 0b000 (SrcID) in bits 0-2.
        let ext_fc = ext.then_some(
            (security_level_bits(self.security_level) << SECURITY_LEVEL_SHIFT)
                | if self.individual_key { 0x20 } else { 0 }
                | if self.rx_after_tx { 0x40 } else { 0 }
                | if self.to_gpd { 0x80 } else { 0 },
        );
        (fc, ext_fc)
    }

    /// Whether the Extended NWK FC must be present (A.1.4.1.3).
    #[inline]
    #[must_use = "the requirement is only computed"]
    pub const fn needs_ext(&self) -> bool {
        self.security_level != SecurityLevel::None
            || self.rx_after_tx
            || self.to_gpd
            || (self.frame_type == Kind::Maintenance && self.src_id.is_some())
    }
}

/// MAC-level information extracted from a raw 802.15.4 frame by
/// [`parse_mac`] (used by GPD-side receivers that have no MAC layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacFrameInfo {
    /// Offset of the MAC payload within the frame.
    pub payload_offset: usize,
    /// MAC sequence number.
    pub seq:            u8,
    /// MAC source extended address, when present.
    pub src_ieee:       Option<IeeeAddress>,
}

/// True if `msdu` starts with a NWK FC of protocol version 3 and a defined
/// GP frame type. Cheap pre-check for the NWK receive demultiplexer.
#[inline]
#[must_use = "the frame is only classified"]
pub const fn is_gpdf(msdu: &[u8]) -> bool {
    match msdu.first() {
        Some(&fc) => (fc >> PROTOCOL_VERSION_SHIFT) & 0x0F == GP_PROTOCOL_VERSION && fc & 0x03 <= 1,
        None => false,
    }
}

/// Parse the NWK part of a GPDF.
///
/// `mac_src_ieee` must carry the MAC source extended address for
/// `ApplicationID` 0b010 frames.
///
/// # Errors
///
/// [`Error::NotGpdf`] if the protocol version is not 3, [`Error::Truncated`]
/// if a field or the payload is missing, and [`Error::Unsupported`] for a
/// reserved frame type or `ApplicationID`, an LPED frame, security level 0b01
/// (deprecated), a protected maintenance frame or an IEEE-addressed frame
/// without `mac_src_ieee`.
#[inline]
pub const fn parse(msdu: &[u8], mac_seq: u8, mac_src_ieee: Option<IeeeAddress>) -> Result<Gpdf<'_>> {
    let mut reader = Reader::new(msdu);
    let fc = reader.u8()?;
    if (fc >> PROTOCOL_VERSION_SHIFT) & 0x0F != GP_PROTOCOL_VERSION {
        return Err(Error::NotGpdf);
    }
    let frame_type = match fc & 0x03 {
        0 => Kind::Data,
        1 => Kind::Maintenance,
        _ => return Err(Error::Unsupported),
    };
    let auto_commissioning = fc & 0x40 != 0;
    let ext_present = fc & 0x80 != 0;

    let mut header = GpdfHeader {
        app_id: ApplicationId::SrcId,
        auto_commissioning,
        ext_present,
        frame_counter: 0,
        frame_type,
        gpd_id: None,
        individual_key: false,
        rx_after_tx: false,
        security_level: SecurityLevel::None,
        to_gpd: false,
    };
    if ext_present {
        let ext = reader.u8()?;
        header.app_id = ApplicationId::from_bits(ext)?;
        header.security_level = SecurityLevel::from_bits(ext >> SECURITY_LEVEL_SHIFT);
        header.individual_key = ext & 0x20 != 0;
        header.rx_after_tx = ext & 0x40 != 0;
        header.to_gpd = ext & 0x80 != 0;
    }
    if header.security_level == SecurityLevel::Reserved {
        return Err(Error::Unsupported);
    }
    if frame_type == Kind::Maintenance && header.security_level != SecurityLevel::None {
        return Err(Error::Unsupported);
    }

    match header.app_id {
        ApplicationId::SrcId => {
            if frame_type == Kind::Data || ext_present {
                header.gpd_id = Some(GpdId::SrcId(reader.u32()?));
            }
        },
        ApplicationId::Ieee => {
            let endpoint = reader.u8()?;
            let ieee = mac_src_ieee.ok_or(Error::Unsupported)?;
            header.gpd_id = Some(GpdId::Ieee { ieee, endpoint });
        },
        ApplicationId::Lped => return Err(Error::Unsupported),
    }

    let protected = header.security_level.is_protected();
    if protected {
        header.frame_counter = reader.u32()?;
    }
    let body = reader.rest();
    let (raw_header, _) = msdu.split_at_checked(msdu.len().saturating_sub(body.len())).ok_or(Error::Truncated)?;
    let (payload, mic) = if protected {
        let (payload, mic) = body.split_last_chunk::<MIC_LEN>().ok_or(Error::Truncated)?;
        (payload, Some(*mic))
    } else {
        (body, None)
    };
    if payload.is_empty() {
        return Err(Error::Truncated);
    }
    Ok(Gpdf { header, mac_seq, mic, payload, raw_header })
}

/// Parse an unsecured IEEE 802.15.4-2006 data frame header (without FCS).
///
/// # Errors
///
/// [`Error::NotGpdf`] if the frame is not a data frame, [`Error::Truncated`]
/// if the header is cut short, and [`Error::Unsupported`] for a secured frame
/// or a reserved addressing mode.
#[inline]
pub const fn parse_mac(frame: &[u8]) -> Result<MacFrameInfo> {
    let mut reader = Reader::new(frame);
    let fc = reader.u16()?;
    if fc & 0x07 != 0x01 {
        return Err(Error::NotGpdf);
    }
    if fc & 0x08 != 0 {
        return Err(Error::Unsupported);
    }
    let pan_compress = fc & 0x40 != 0;
    let dst_mode = (fc >> MAC_DST_MODE_SHIFT) & 0x03;
    let src_mode = (fc >> MAC_SRC_MODE_SHIFT) & 0x03;
    let seq = reader.u8()?;
    match dst_mode {
        0 => {},
        2 => {
            reader.bytes(4)?;
        },
        3 => {
            reader.bytes(10)?;
        },
        _ => return Err(Error::Unsupported),
    }
    if src_mode != 0 && !(pan_compress && dst_mode != 0) {
        reader.bytes(2)?;
    }
    let src_ieee = match src_mode {
        0 => None,
        2 => {
            reader.bytes(2)?;
            None
        },
        3 => Some(reader.array::<8>()?),
        _ => return Err(Error::Unsupported),
    };
    let payload_offset = frame.len().saturating_sub(reader.remaining());
    Ok(MacFrameInfo { payload_offset, seq, src_ieee })
}

/// The two-bit wire code of a security level (Extended NWK FC bits 3-4, and
/// the Security Options of the GP tables).
pub(crate) const fn security_level_bits(level: SecurityLevel) -> u8 {
    match level {
        SecurityLevel::None => 0b00,
        SecurityLevel::Reserved => 0b01,
        SecurityLevel::FullCounterMic => 0b10,
        SecurityLevel::Encrypted => 0b11,
    }
}

/// Write the GPDF NWK header (NWK FC .. frame counter) into `out` and return
/// its length. This is also the CCM* header for security levels 0b10/0b11.
///
/// # Errors
///
/// [`Error::Unsupported`] for security level 0b01 or a data frame without a
/// `SrcID`, and [`Error::BufferFull`] if `out` is too short.
#[inline]
pub const fn write_header(out: &mut [u8], params: &GpdfParams) -> Result<usize> {
    if params.security_level == SecurityLevel::Reserved {
        return Err(Error::Unsupported);
    }
    if params.frame_type == Kind::Data && params.src_id.is_none() {
        return Err(Error::Unsupported);
    }
    let mut writer = Writer::new(out);
    let (fc, ext_fc) = params.control_bytes();
    writer.u8(fc)?;
    if let Some(ext) = ext_fc {
        writer.u8(ext)?;
    }
    if let Some(src) = params.src_id {
        writer.u32(src)?;
    }
    if params.security_level.is_protected() {
        writer.u32(params.frame_counter)?;
    }
    Ok(writer.len())
}

/// Write the minimal GPDF MAC header: data frame, no ACK request,
/// destination PAN 0xFFFF / short 0xFFFF, no source address.
///
/// # Errors
///
/// [`Error::BufferFull`] if `out` is shorter than [`GPD_MAC_HEADER_LEN`].
#[inline]
pub const fn write_mac_header(out: &mut [u8], seq: u8) -> Result<usize> {
    let mut writer = Writer::new(out);
    writer.bytes(&[0x01, 0x08, seq, 0xFF, 0xFF, 0xFF, 0xFF])?;
    Ok(writer.len())
}

#[cfg(test)]
mod tests {
    use super::{
        ApplicationId,
        Error,
        GpdId,
        GpdfParams,
        Kind,
        SecurityLevel,
        is_gpdf,
        parse,
        parse_mac,
        write_header,
    };

    // GP spec A.1.5.5.4 inputs (SrcID 0x87654321, FC 2, level 3 shared
    // key C0..CF, command 0x20) with the data frame type NWK FC 0x8C. The
    // spec's packet uses the reserved frame type 0x8E; ciphertext/MIC here
    // were computed with an independent CCM* implementation.
    const L3_SHARED: [u8; 22] = [
        0x01, 0x08, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0x8C, 0x18, 0x21, 0x43, 0x65, 0x87, 0x02, 0x00, 0x00, 0x00, 0x83,
        0xCA, 0x43, 0x24, 0xDD,
    ];

    #[test]
    fn parses_spec_level3_frame() {
        let mac = assert_ok!(parse_mac(&L3_SHARED));
        assert_eq!(mac.seq, 2);
        assert_eq!(mac.payload_offset, 7);
        let msdu = assert_some!(L3_SHARED.get(mac.payload_offset..));
        assert!(is_gpdf(msdu));
        let frame = assert_ok!(parse(msdu, mac.seq, None));
        assert_eq!(frame.header.gpd_id, Some(GpdId::SrcId(0x8765_4321)));
        assert_eq!(frame.header.security_level, SecurityLevel::Encrypted);
        assert_eq!(frame.header.frame_counter, 2);
        assert_eq!(frame.payload, &[0x83]);
        assert_eq!(frame.mic, Some([0xCA, 0x43, 0x24, 0xDD]));
        assert_eq!(Some(frame.raw_header), msdu.get(..10));
    }

    #[test]
    fn rejects_non_gp_and_level1() {
        assert_eq!(parse(&[0x08, 0x02], 0, None), Err(Error::NotGpdf));
        // Level 0b01 (deprecated).
        let level1 = [0x8C, 0x08, 0x21, 0x43, 0x65, 0x87, 0x20, 0xB9, 0xB3];
        assert_eq!(parse(&level1, 2, None), Err(Error::Unsupported));
    }

    #[test]
    fn unprotected_and_maintenance_frames() {
        // No ext FC: App 0, level 0, SrcID present, Toggle.
        let toggle = assert_ok!(parse(&[0x0C, 0x78, 0x56, 0x34, 0x12, 0x22], 9, None));
        assert_eq!(toggle.header.gpd_id, Some(GpdId::SrcId(0x1234_5678)));
        assert_eq!(toggle.payload, &[0x22]);
        assert_eq!(toggle.mic, None);
        // Maintenance frame without ext FC: no SrcID (Channel Request).
        let maintenance = assert_ok!(parse(&[0x0D, 0xE3, 0x45], 1, None));
        assert_eq!(maintenance.header.frame_type, Kind::Maintenance);
        assert_eq!(maintenance.header.gpd_id, None);
        assert_eq!(maintenance.payload, &[0xE3, 0x45]);
    }

    #[test]
    fn parses_protected_ieee_application_id() {
        let ieee = [0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE];
        let msdu = [
            0x8C, // data, protocol 3, extended NWK frame control
            0x1A, // IEEE ApplicationID, encrypted security level
            0x0B, // GPD endpoint
            0x02, 0x00, 0x00, 0x00, // frame counter
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, // ciphertext and MIC
        ];
        let frame = assert_ok!(parse(&msdu, 7, Some(ieee)));
        assert_eq!(frame.header.app_id, ApplicationId::Ieee);
        assert_eq!(frame.header.gpd_id, Some(GpdId::Ieee { ieee, endpoint: 0x0B }));
        assert_eq!(frame.header.frame_counter, 2);
        assert_eq!(Some(frame.raw_header), msdu.get(..7));
        assert_eq!(frame.payload, &[0xAA]);
        assert_eq!(frame.mic, Some([0xBB, 0xCC, 0xDD, 0xEE]));
    }

    /// The spec header of [`header_builder_round_trips`], built at compile
    /// time.
    const _: () = {
        let params = GpdfParams {
            auto_commissioning: false,
            frame_counter:      2,
            frame_type:         Kind::Data,
            individual_key:     false,
            rx_after_tx:        false,
            security_level:     SecurityLevel::Encrypted,
            src_id:             Some(0x8765_4321),
            to_gpd:             false,
        };
        assert!(params.needs_ext(), "a protected frame needs the Extended NWK FC");
        assert!(matches!(params.control_bytes(), (0x8C, Some(0x18))), "the control bytes differ");
        let mut buf = [0_u8; 16];
        assert!(matches!(write_header(&mut buf, &params), Ok(10)), "the header length differs");
        assert!(
            matches!(buf.first_chunk::<10>(), Some(&[0x8C, 0x18, 0x21, 0x43, 0x65, 0x87, 0x02, 0x00, 0x00, 0x00])),
            "the header bytes differ"
        );
        let maintenance =
            GpdfParams { frame_type: Kind::Maintenance, security_level: SecurityLevel::None, src_id: None, ..params };
        assert!(!maintenance.needs_ext(), "an unprotected maintenance frame needs no Extended NWK FC");
        assert!(matches!(write_header(&mut buf, &maintenance), Ok(1)), "a maintenance header is one byte");
        let unaddressed = GpdfParams { src_id: None, ..params };
        assert!(
            matches!(write_header(&mut buf, &unaddressed), Err(Error::Unsupported)),
            "a data frame needs its SrcID"
        );
    };

    #[test]
    fn header_builder_round_trips() {
        let params = GpdfParams {
            auto_commissioning: false,
            frame_counter:      2,
            frame_type:         Kind::Data,
            individual_key:     false,
            rx_after_tx:        false,
            security_level:     SecurityLevel::Encrypted,
            src_id:             Some(0x8765_4321),
            to_gpd:             false,
        };
        let mut buf = [0_u8; 16];
        let len = assert_ok!(write_header(&mut buf, &params));
        assert_eq!(buf.get(..len), L3_SHARED.get(7..17));
    }
}
