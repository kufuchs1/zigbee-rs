//! Green Power security processing (GP spec A.1.5.3 – A.1.5.4, A.3.7).
//!
//! Only security levels 0b10 (full counter + MIC) and 0b11 (encryption +
//! full counter + MIC) are implemented; level 0b01 is reserved since GP 1.1.
//! All functions are generic over a [`ForwardAesProvider`] so platforms with
//! an AES accelerator can use it.

use crate::{
    Error,
    Result,
    codec::Writer,
    frame::{Gpdf, GpdfParams, MAX_GPD_PAYLOAD, MIC_LEN, write_header, write_mac_header},
    types::{GpdId, SecurityLevel},
};
use heapless::Vec;
use zigbee_crypto::{
    AesKey,
    CCM_STAR_BUFFER_CAPACITY,
    CCM_STAR_NONCE_LEN,
    ForwardAesProvider,
    ccm_star_decrypt_with,
    ccm_star_encrypt_with,
};

/// The default Zigbee trust-centre link key `ZigBeeAlliance09`, used by GP
/// for over-the-air protection of GPD keys during commissioning.
pub const DEFAULT_TC_LINK_KEY: AesKey = *b"ZigBeeAlliance09";
/// CCM* nonce security-control byte for GP (A.1.5.4.1).
pub const SECURITY_CONTROL: u8 = 0x05;
/// Security-control byte for GPDFs sent to an `ApplicationID` 0b010 GPD.
pub const SECURITY_CONTROL_TO_IEEE_GPD: u8 = 0xC5;
/// Length of a GPD key.
const KEY_LEN: usize = 16;
/// Longest GPDF NWK header (NWK FC .. frame counter) this module protects:
/// NWK FC, Extended NWK FC, `SrcID` and frame counter.
const MAX_HEADER_LEN: usize = 10;

/// A CCM* output: the (encrypted) payload followed by the MIC.
type Sealed = Vec<u8, CCM_STAR_BUFFER_CAPACITY>;

/// Clear GPD `CommandID` + payload buffer.
pub type GpdPayload = Vec<u8, MAX_GPD_PAYLOAD>;

/// Frame direction relative to the GPD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Direction {
    /// Frame sent by the GPD.
    FromGpd,
    /// Frame sent to the GPD.
    ToGpd,
}

/// Parameters of an outgoing protected GPDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SealContext {
    /// Direction of the frame.
    pub direction:     Direction,
    /// Security frame counter carried in the header.
    pub frame_counter: u32,
    /// GPD the frame is sent by / to.
    pub gpd:           GpdId,
    /// Security level (0b10 or 0b11).
    pub level:         SecurityLevel,
}

impl SealContext {
    /// The parameters of a frame of `gpd` with `frame_counter`, protected at
    /// `level` and sent in `direction`.
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn new(gpd: GpdId, frame_counter: u32, level: SecurityLevel, direction: Direction) -> Self {
        Self { direction, frame_counter, gpd, level }
    }
}

/// A TC-LK protected GPD key: 16 encrypted key bytes and a 4-byte MIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WrappedKey {
    /// Encrypted key.
    pub key: [u8; KEY_LEN],
    /// Key MIC.
    pub mic: [u8; MIC_LEN],
}

impl WrappedKey {
    /// The protected key `key` with its `mic`.
    #[inline]
    #[must_use = "the wrapped key is only built"]
    pub const fn new(key: [u8; KEY_LEN], mic: [u8; MIC_LEN]) -> Self { Self { key, mic } }
}

/// Build a complete GPDF MAC frame without FCS and return its length.
///
/// The frame is the minimal GP MAC header (A.1.4.1.1, destination
/// PAN/address 0xFFFF, no source), the NWK header described by `params`, and
/// `command_id` + `payload`, protected with `key` when
/// `params.security_level` is 0b10/0b11.
///
/// Shared by the GPD (frames to a GPP) and the proxy's `TempMaster`
/// (frames to a GPD, `params.to_gpd`).
///
/// # Errors
///
/// [`Error::BufferFull`] when the command does not fit a GPDF or `out`,
/// [`Error::AuthFailed`] for a protected frame without `key`,
/// [`Error::Unsupported`] for a protected frame without `SrcID` and the
/// errors of [`write_header`] and [`seal`].
#[inline]
pub fn build_gpdf<P>(
    provider: &mut P,
    key: Option<&AesKey>,
    params: &GpdfParams,
    mac_seq: u8,
    command_id: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize>
where
    P: ForwardAesProvider,
{
    if payload.len() >= MAX_GPD_PAYLOAD {
        return Err(Error::BufferFull);
    }
    let mac_len = write_mac_header(out, mac_seq)?;
    let after_mac = out.get_mut(mac_len..).ok_or(Error::BufferFull)?;
    let header_len = write_header(after_mac, params)?;
    let (header, body) = after_mac.split_at_mut_checked(header_len).ok_or(Error::BufferFull)?;
    let mut clear_buf = [0_u8; MAX_GPD_PAYLOAD];
    let clear = concat(&mut clear_buf, &[command_id], payload)?;
    let body_len = if params.security_level.is_protected() {
        let gpd_key = key.ok_or(Error::AuthFailed)?;
        let gpd = GpdId::SrcId(params.src_id.ok_or(Error::Unsupported)?);
        let direction = if params.to_gpd { Direction::ToGpd } else { Direction::FromGpd };
        let context = SealContext::new(gpd, params.frame_counter, params.security_level, direction);
        seal(provider, gpd_key, &context, header, clear, body)?
    } else {
        let mut writer = Writer::new(body);
        writer.bytes(clear)?;
        writer.len()
    };
    mac_len.checked_add(header_len).and_then(|len| len.checked_add(body_len)).ok_or(Error::BufferFull)
}

/// Open a CCM* `ciphertext_and_mic` with `key`.
fn ccm_open<P>(
    provider: &mut P,
    key: &AesKey,
    nonce: &[u8; CCM_STAR_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_mic: &[u8],
) -> Result<Sealed>
where
    P: ForwardAesProvider,
{
    let mut cipher = provider.forward_cipher(key);
    ccm_star_decrypt_with(&mut cipher, nonce, aad, ciphertext_and_mic)
        .or(Err(Error::CipherFailure))?
        .ok_or(Error::AuthFailed)
}

/// Seal `plaintext` with `key` under CCM*: the ciphertext and the MIC.
fn ccm_seal<P>(
    provider: &mut P,
    key: &AesKey,
    nonce: &[u8; CCM_STAR_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Sealed>
where
    P: ForwardAesProvider,
{
    let mut cipher = provider.forward_cipher(key);
    ccm_star_encrypt_with(&mut cipher, nonce, aad, plaintext).or(Err(Error::CipherFailure))?.ok_or(Error::BufferFull)
}

/// `first` followed by `second`, written to the start of `buf`.
const fn concat<'buf>(buf: &'buf mut [u8], first: &[u8], second: &[u8]) -> Result<&'buf [u8]> {
    let mut writer = Writer::new(buf);
    writer.bytes(first)?;
    writer.bytes(second)?;
    let len = writer.len();
    buf.get(..len).ok_or(Error::BufferFull)
}

/// The nonce and the CCM* header of the TC-LK protection of a key of `gpd`
/// (A.1.5.3.3.3).
const fn key_wrap_params(gpd: &GpdId, direction: Direction, frame_counter: u32) -> ([u8; CCM_STAR_NONCE_LEN], [u8; 4]) {
    let header = gpd.low32().to_le_bytes();
    let counter = match direction {
        Direction::FromGpd => gpd.low32(),
        Direction::ToGpd => frame_counter,
    };
    (nonce(gpd, counter, direction), header)
}

/// Build the 13-byte GP CCM* nonce.
#[inline]
#[must_use = "the nonce is only built"]
pub const fn nonce(gpd: &GpdId, frame_counter: u32, direction: Direction) -> [u8; CCM_STAR_NONCE_LEN] {
    let ([source0, source1, source2, source3, source4, source5, source6, source7], control) = match *gpd {
        GpdId::Ieee { endpoint: _, ieee } => (ieee, match direction {
            Direction::FromGpd => SECURITY_CONTROL,
            Direction::ToGpd => SECURITY_CONTROL_TO_IEEE_GPD,
        }),
        GpdId::SrcId(src_id) => {
            let [id0, id1, id2, id3] = src_id.to_le_bytes();
            let [low0, low1, low2, low3] = match direction {
                Direction::FromGpd => [id0, id1, id2, id3],
                Direction::ToGpd => [0; 4],
            };
            ([low0, low1, low2, low3, id0, id1, id2, id3], SECURITY_CONTROL)
        },
    };
    let [counter0, counter1, counter2, counter3] = frame_counter.to_le_bytes();
    [
        source0, source1, source2, source3, source4, source5, source6, source7, counter0, counter1, counter2, counter3,
        control,
    ]
}

/// Verify (and for level 0b11 decrypt) a received protected GPDF.
///
/// Returns the clear GPD `CommandID` + payload. Unprotected frames are
/// returned unchanged. `direction` is the direction the frame was sent in
/// (a proxy receiving from a GPD uses [`Direction::FromGpd`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a protected frame without GPD ID, with a
/// header longer than a GPDF header or at security level 0b01,
/// [`Error::Truncated`] for a protected frame without MIC,
/// [`Error::BufferFull`] for a payload longer than [`MAX_GPD_PAYLOAD`],
/// [`Error::AuthFailed`] when the MIC does not match and
/// [`Error::CipherFailure`] when the AES backend fails.
#[inline]
pub fn open<P>(provider: &mut P, key: &AesKey, frame: &Gpdf<'_>, direction: Direction) -> Result<GpdPayload>
where
    P: ForwardAesProvider,
{
    let level = frame.header.security_level;
    if !level.is_protected() {
        return Ok(GpdPayload::from_slice(frame.payload)?);
    }
    let gpd = frame.header.gpd_id.ok_or(Error::Unsupported)?;
    let mic = frame.mic.ok_or(Error::Truncated)?;
    let frame_nonce = nonce(&gpd, frame.header.frame_counter, direction);
    if frame.payload.len() > MAX_GPD_PAYLOAD {
        return Err(Error::BufferFull);
    }
    match level {
        SecurityLevel::Encrypted => {
            let mut sealed_buf = [0_u8; MAX_GPD_PAYLOAD + MIC_LEN];
            let sealed = concat(&mut sealed_buf, frame.payload, &mic)?;
            let clear = ccm_open(provider, key, &frame_nonce, frame.raw_header, sealed)?;
            Ok(GpdPayload::from_slice(&clear)?)
        },
        SecurityLevel::FullCounterMic => {
            if frame.raw_header.len() > MAX_HEADER_LEN {
                return Err(Error::Unsupported);
            }
            let mut aad_buf = [0_u8; MAX_HEADER_LEN + MAX_GPD_PAYLOAD];
            let aad = concat(&mut aad_buf, frame.raw_header, frame.payload)?;
            ccm_open(provider, key, &frame_nonce, aad, &mic)?;
            Ok(GpdPayload::from_slice(frame.payload)?)
        },
        SecurityLevel::None | SecurityLevel::Reserved => Err(Error::Unsupported),
    }
}

/// Protect an outgoing GPD `CommandID` + payload.
///
/// `header` is the GPDF NWK header (NWK FC .. frame counter) exactly as it
/// will be transmitted. Writes the protected payload followed by the MIC
/// into `out` and returns the written length.
///
/// # Errors
///
/// [`Error::BufferFull`] when `payload`, `header` or the protected payload
/// does not fit, [`Error::Unsupported`] for security levels 0b00 and 0b01
/// and [`Error::CipherFailure`] when the AES backend fails.
#[inline]
pub fn seal<P>(
    provider: &mut P,
    key: &AesKey,
    ctx: &SealContext,
    header: &[u8],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize>
where
    P: ForwardAesProvider,
{
    if payload.len() > MAX_GPD_PAYLOAD || header.len() > MAX_HEADER_LEN {
        return Err(Error::BufferFull);
    }
    if out.len() < payload.len().checked_add(MIC_LEN).ok_or(Error::BufferFull)? {
        return Err(Error::BufferFull);
    }
    let frame_nonce = nonce(&ctx.gpd, ctx.frame_counter, ctx.direction);
    let mut writer = Writer::new(out);
    match ctx.level {
        SecurityLevel::Encrypted => writer.bytes(&ccm_seal(provider, key, &frame_nonce, header, payload)?)?,
        SecurityLevel::FullCounterMic => {
            let mut aad_buf = [0_u8; MAX_HEADER_LEN + MAX_GPD_PAYLOAD];
            let aad = concat(&mut aad_buf, header, payload)?;
            let mic = ccm_seal(provider, key, &frame_nonce, aad, &[])?;
            writer.bytes(payload)?;
            writer.bytes(&mic)?;
        },
        SecurityLevel::None | SecurityLevel::Reserved => return Err(Error::Unsupported),
    }
    Ok(writer.len())
}

/// Recover a TC-LK protected GPD key (inverse of [`wrap_key`]).
///
/// # Errors
///
/// [`Error::AuthFailed`] when the MIC does not match and
/// [`Error::CipherFailure`] when the AES backend fails.
#[inline]
pub fn unwrap_key<P>(
    provider: &mut P,
    tc_link_key: &AesKey,
    gpd: &GpdId,
    direction: Direction,
    frame_counter: u32,
    wrapped: &WrappedKey,
) -> Result<AesKey>
where
    P: ForwardAesProvider,
{
    let (key_nonce, header) = key_wrap_params(gpd, direction, frame_counter);
    let mut sealed_buf = [0_u8; KEY_LEN + MIC_LEN];
    let sealed = concat(&mut sealed_buf, &wrapped.key, &wrapped.mic)?;
    let clear = ccm_open(provider, tc_link_key, &key_nonce, &header, sealed)?;
    clear.first_chunk().copied().ok_or(Error::CipherFailure)
}

/// Protect a GPD key with a TC link key (A.1.5.3.3.3).
///
/// For [`Direction::FromGpd`] (key inside a Commissioning GPDF)
/// `frame_counter` is ignored. For [`Direction::ToGpd`] (Commissioning
/// Reply) it is the counter of the triggering GPDF + 1.
///
/// # Errors
///
/// [`Error::CipherFailure`] when the AES backend fails.
#[inline]
pub fn wrap_key<P>(
    provider: &mut P,
    tc_link_key: &AesKey,
    gpd: &GpdId,
    direction: Direction,
    frame_counter: u32,
    key: &AesKey,
) -> Result<WrappedKey>
where
    P: ForwardAesProvider,
{
    let (key_nonce, header) = key_wrap_params(gpd, direction, frame_counter);
    let sealed = ccm_seal(provider, tc_link_key, &key_nonce, &header, key)?;
    let (encrypted, mic) = sealed.split_first_chunk().ok_or(Error::CipherFailure)?;
    Ok(WrappedKey::new(*encrypted, *mic.first_chunk().ok_or(Error::CipherFailure)?))
}

#[cfg(test)]
mod tests {
    use super::{
        AesKey,
        DEFAULT_TC_LINK_KEY,
        Direction,
        Error,
        GpdId,
        SealContext,
        SecurityLevel,
        nonce,
        open,
        seal,
        unwrap_key,
        wrap_key,
    };
    use crate::{
        frame::{self, Gpdf, GpdfHeader, GpdfParams, MIC_LEN, parse, write_header},
        types::{ApplicationId, cmd},
    };
    use zigbee_crypto::SoftwareAesProvider;

    const KEY_C0: AesKey =
        [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF];

    #[test]
    fn spec_nonce_vectors() {
        let gpd = GpdId::SrcId(0x8765_4321);
        assert_eq!(nonce(&gpd, 2, Direction::FromGpd), [
            0x21, 0x43, 0x65, 0x87, 0x21, 0x43, 0x65, 0x87, 0x02, 0, 0, 0, 0x05
        ]);
        assert_eq!(nonce(&gpd, 2, Direction::ToGpd), [0, 0, 0, 0, 0x21, 0x43, 0x65, 0x87, 0x02, 0, 0, 0, 0x05]);
    }

    /// The spec packets use NWK FC 0x8E (reserved frame type 0b10), which
    /// `frame::parse` correctly rejects, so build the parsed view directly
    /// from the spec inputs: `SrcID` 0x87654321, FC 2, shared key C0..CF.
    fn spec_gpdf(msdu: &[u8; 15], level: SecurityLevel) -> Option<Gpdf<'_>> {
        let (raw_header, rest) = msdu.split_first_chunk::<10>()?;
        let (payload, mic) = rest.split_last_chunk::<MIC_LEN>()?;
        let [_, _, _, _, _, _, counter @ ..] = *raw_header;
        Some(Gpdf {
            header: GpdfHeader {
                app_id:             ApplicationId::SrcId,
                auto_commissioning: false,
                ext_present:        true,
                frame_counter:      u32::from_le_bytes(counter),
                frame_type:         frame::Kind::Data,
                gpd_id:             Some(GpdId::SrcId(0x8765_4321)),
                individual_key:     false,
                rx_after_tx:        false,
                security_level:     level,
                to_gpd:             false,
            },
            mac_seq: 2,
            mic: Some(*mic),
            payload,
            raw_header,
        })
    }

    /// Open the spec packet `msdu` at `level`, expecting command 0x20, and
    /// seal command 0x20 again to the same protected payload and MIC.
    fn spec_round_trip(msdu: &[u8; 15], level: SecurityLevel) {
        let frame = assert_some!(spec_gpdf(msdu, level));
        let mut provider = SoftwareAesProvider::new();
        assert_eq!(assert_ok!(open(&mut provider, &KEY_C0, &frame, Direction::FromGpd)).as_slice(), &[0x20]);

        let mut out = [0_u8; 8];
        let len = assert_ok!(seal(
            &mut provider,
            &KEY_C0,
            &SealContext::new(GpdId::SrcId(0x8765_4321), 2, level, Direction::FromGpd),
            frame.raw_header,
            &[0x20],
            &mut out,
        ));
        assert_eq!(out.get(..len), msdu.get(10..));
    }

    #[test]
    fn spec_level2_shared_key_vector() {
        // A.1.5.5.3 transmitted packet: 8E 10 21 43 65 87 02 00 00 00 20 | 0F
        // C0 B0 79
        let msdu = [0x8E, 0x10, 0x21, 0x43, 0x65, 0x87, 0x02, 0x00, 0x00, 0x00, 0x20, 0x0F, 0xC0, 0xB0, 0x79];
        spec_round_trip(&msdu, SecurityLevel::FullCounterMic);
    }

    #[test]
    fn spec_level3_shared_key_vector() {
        // A.1.5.5.4 transmitted packet: 8E 18 .. 02 00 00 00 | 83 | 0F 98 8F
        // C2. (The spec's step-by-step "calculation" wrongly appends the
        // plaintext to the AAD and yields D2 EC 4A B6; the transmitted
        // packet matches standard CCM*.)
        let msdu = [0x8E, 0x18, 0x21, 0x43, 0x65, 0x87, 0x02, 0x00, 0x00, 0x00, 0x83, 0x0F, 0x98, 0x8F, 0xC2];
        spec_round_trip(&msdu, SecurityLevel::Encrypted);
    }

    #[test]
    fn protected_ieee_gpdf_round_trips_at_levels_2_and_3() {
        let ieee = [0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE];
        let gpd = GpdId::Ieee { ieee, endpoint: 0x0B };
        let mut provider = SoftwareAesProvider::new();

        for level in [SecurityLevel::FullCounterMic, SecurityLevel::Encrypted] {
            let frame_counter = 0x1234_5678;
            let [counter0, counter1, counter2, counter3] = u32::to_le_bytes(frame_counter);
            let header = [0x8C, 0x02 | (u8::from(level) << 3_u8), 0x0B, counter0, counter1, counter2, counter3];
            let clear = [cmd::TOGGLE, 0x5A];
            let mut protected = [0_u8; 16];
            let protected_len = assert_ok!(seal(
                &mut provider,
                &KEY_C0,
                &SealContext::new(gpd, frame_counter, level, Direction::FromGpd),
                &header,
                &clear,
                &mut protected,
            ));
            let mut msdu = heapless::Vec::<u8, 32>::new();
            assert_ok!(msdu.extend_from_slice(&header));
            assert_ok!(msdu.extend_from_slice(assert_some!(protected.get(..protected_len))));

            let frame = assert_ok!(parse(&msdu, 7, Some(ieee)));
            assert_eq!(frame.header.gpd_id, Some(gpd));
            assert_eq!(frame.header.security_level, level);
            assert_eq!(assert_ok!(open(&mut provider, &KEY_C0, &frame, Direction::FromGpd)).as_slice(), &clear);

            let mut forged = msdu.clone();
            *assert_some!(forged.last_mut()) ^= 1;
            let forged_frame = assert_ok!(parse(&forged, 7, Some(ieee)));
            assert_eq!(open(&mut provider, &KEY_C0, &forged_frame, Direction::FromGpd), Err(Error::AuthFailed));
        }
    }

    #[test]
    fn tampered_frame_fails_auth() {
        // Frame counter changed from 2 to 3 in the authenticated header.
        let msdu = [0x8E, 0x18, 0x21, 0x43, 0x65, 0x87, 0x03, 0x00, 0x00, 0x00, 0x83, 0x0F, 0x98, 0x8F, 0xC2];
        let frame = assert_some!(spec_gpdf(&msdu, SecurityLevel::Encrypted));
        let mut provider = SoftwareAesProvider::new();
        assert_eq!(open(&mut provider, &KEY_C0, &frame, Direction::FromGpd), Err(Error::AuthFailed));
    }

    #[test]
    fn spec_tclk_key_protection_vectors() {
        let mut provider = SoftwareAesProvider::new();
        let gpd = GpdId::SrcId(0x1234_5678);
        let wrapped = assert_ok!(wrap_key(&mut provider, &DEFAULT_TC_LINK_KEY, &gpd, Direction::FromGpd, 0, &KEY_C0));
        assert_eq!(wrapped.key, [
            0x7D, 0x17, 0x7B, 0xD2, 0x9E, 0xA0, 0xFD, 0xA6, 0xB0, 0x17, 0x03, 0x65, 0x87, 0xDC, 0x26, 0x00
        ]);
        assert_eq!(wrapped.mic, [0x61, 0xF1, 0x63, 0xA9]);
        let key = assert_ok!(unwrap_key(&mut provider, &DEFAULT_TC_LINK_KEY, &gpd, Direction::FromGpd, 0, &wrapped));
        assert_eq!(key, KEY_C0);

        let key2 = [0x16, 0x68, 0x16, 0x68, 0x16, 0x68, 0x16, 0x68, 0x16, 0x68, 0x16, 0x68, 0x16, 0x68, 0x16, 0x68];
        let wrapped2 = assert_ok!(wrap_key(&mut provider, &DEFAULT_TC_LINK_KEY, &gpd, Direction::FromGpd, 0, &key2));
        assert_eq!(wrapped2.key, [
            0xAB, 0xBE, 0xAF, 0x79, 0x4C, 0x0D, 0x2D, 0x09, 0x6E, 0xB6, 0xDF, 0xC6, 0x5D, 0x79, 0xFE, 0xA7
        ]);
        assert_eq!(wrapped2.mic, [0x67, 0x31, 0x42, 0x6A]);
    }

    #[test]
    fn seal_open_round_trip_to_gpd() {
        let mut provider = SoftwareAesProvider::new();
        let params = GpdfParams {
            auto_commissioning: false,
            frame_counter:      77,
            frame_type:         frame::Kind::Data,
            individual_key:     true,
            rx_after_tx:        false,
            security_level:     SecurityLevel::Encrypted,
            src_id:             Some(0x1234_5678),
            to_gpd:             true,
        };
        let mut buf = [0_u8; 40];
        let header_len = assert_ok!(write_header(&mut buf, &params));
        let (header, rest) = assert_some!(buf.split_at_mut_checked(header_len));
        let protected_len = assert_ok!(seal(
            &mut provider,
            &KEY_C0,
            &SealContext::new(GpdId::SrcId(0x1234_5678), 77, SecurityLevel::Encrypted, Direction::ToGpd),
            header,
            &[0xF0, 0x00],
            rest,
        ));
        let frame_len = assert_some!(header_len.checked_add(protected_len));
        let frame = assert_ok!(parse(assert_some!(buf.get(..frame_len)), 0, None));
        assert!(frame.header.to_gpd);
        assert_eq!(assert_ok!(open(&mut provider, &KEY_C0, &frame, Direction::ToGpd)).as_slice(), &[0xF0, 0x00]);
        assert_eq!(open(&mut provider, &KEY_C0, &frame, Direction::FromGpd), Err(Error::AuthFailed));
    }
}
