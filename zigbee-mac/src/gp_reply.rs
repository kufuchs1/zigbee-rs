//! A Green Power `TempMaster` reply armed in the radio (`timed-tx`).
//!
//! A bidirectional GPD listens for its reply `gpTxOffset` (20 ms) after its
//! GPDF. When the reply waits for the task that processes received frames,
//! any work in that task (relaying broadcasts, flash writes, logging) can
//! delay it past the GPD's window: on the ESP32-H2 combo the trigger
//! reached the stack 68–173 ms after it ended during a commissioning burst
//! (2026-11-17). A PHY that implements [`crate::RadioPhy::arm_gp_reply`]
//! instead starts the pre-built reply from its receive interrupt: it
//! recognises the trigger with [`gpdf_triggers_reply`] and transmits the
//! frame at the instant itself.
//!
//! Only unprotected triggers are recognised (Commissioning and other
//! security-level-0 GPDFs). Their reply is unprotected too, exactly what
//! the proxy builds for such a trigger in the task, so no security check is
//! skipped; a protected trigger still takes the task path, where the proxy
//! verifies its MIC and freshness.

/// Outcome of an armed reply ([`crate::RadioPhy::take_gp_reply_outcome`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Outcome {
    /// µs after the end of the triggering GPDF as the PHY time-stamps it:
    /// the estimated start on air (`Ok`) or give-up time (`ChannelBusy`),
    /// or, for `Missed`, when the interrupt handled the trigger.
    pub after_us: u32,
    /// `Ok`: the reply started; `Err`: it did not (busy radio, late).
    pub result:   Result<(), crate::PhyError>,
    /// `SrcID` of the GPD the reply was armed for.
    pub src_id:   u32,
}

impl Outcome {
    /// The outcome of the reply armed for `src_id`.
    #[inline]
    #[must_use = "the outcome is only built"]
    pub const fn new(src_id: u32, result: Result<(), crate::PhyError>, after_us: u32) -> Self {
        Self { after_us, result, src_id }
    }
}

/// Length of an IEEE 802.15.4 address in the addressing mode in the two low
/// bits of `mode`; `None` for the reserved mode 1.
const fn address_len(mode: u16) -> Option<usize> {
    match mode & 0x03 {
        0 => Some(0),
        2 => Some(2),
        3 => Some(8),
        _ => None,
    }
}

/// Whether `frame` is an unprotected GP Data GPDF from `src_id` that
/// requests a reply.
///
/// `frame` is a received MAC frame from its frame control field on;
/// trailing FCS or RSSI/LQI bytes are allowed. It matches when the GPD with
/// `ApplicationID` 0 and `SrcID` `src_id` sent it with `rxAfterTx` set (GP 1.1
/// A.1.4.1: NWK frame control with protocol version 3 and the Extended NWK
/// Frame Control field).
///
/// Cheap and allocation-free: PHYs call it in their receive interrupt.
#[inline]
#[must_use = "the decision is only computed"]
pub fn gpdf_triggers_reply(frame: &[u8], src_id: u32) -> bool {
    let Some((&frame_control, rest)) = frame.split_first_chunk::<2>() else {
        return false;
    };
    let fc = u16::from_le_bytes(frame_control);
    // MAC data frame without MAC security.
    if fc & 0x0007 != 0x0001 || fc & 0x0008 != 0 {
        return false;
    }
    let pan_compression = fc & 0x0040 != 0;
    let (Some(dst_len), Some(src_len)) = (address_len(fc >> 10_u8), address_len(fc >> 14_u8)) else {
        return false;
    };
    // A destination address comes with its PAN ID, a source address with
    // its own unless PAN ID compression shares the destination's.
    let dst_pan_len = if dst_len == 0 { 0 } else { 2 };
    let src_pan_len = if src_len == 0 || (pan_compression && dst_len != 0) { 0 } else { 2 };
    // The sequence number, then the addressing fields.
    let addressing: usize = [1, dst_pan_len, dst_len, src_pan_len, src_len].into_iter().sum();
    let Some((&[nwk_fc, ext], nwk_rest)) = rest.get(addressing..).and_then(<[u8]>::split_first_chunk::<2>) else {
        return false;
    };
    let Some(&gpd_src_id) = nwk_rest.first_chunk::<4>() else {
        return false;
    };
    // Data frame (bits 0-1), protocol version 3 (bits 2-5), Extended NWK FC
    // present (bit 7); the Auto-Commissioning bit (6) is either.
    nwk_fc & 0b1011_1111 == 0b1000_1100
        // ApplicationID 0 (bits 0-2), no security (bits 3-4), rxAfterTx (bit
        // 6), from the GPD (bit 7); the SecurityKey bit (5) is either.
        && ext & 0b1101_1111 == 0b0100_0000
        && u32::from_le_bytes(gpd_src_id) == src_id
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: u32 = 0x6A2B_3E41;

    /// A GPDF behind MAC data framing with a short broadcast destination and
    /// no source (as GPDs send), a Commissioning command, then RSSI/LQI in
    /// place of the FCS.
    fn gpdf(nwk_fc: u8, ext: u8, src: u32) -> [u8; 18] {
        let [s0, s1, s2, s3] = src.to_le_bytes();
        [0x01, 0x08, 0x2A, 0xFF, 0xFF, 0xFF, 0xFF, nwk_fc, ext, s0, s1, s2, s3, 0xE0, 0x33, 0x81, 0xC8, 0x99]
    }

    #[test]
    fn unprotected_rx_after_tx_gpdf_from_the_src_id_triggers() {
        // NWK FC 0x8C: data, version 3, extended FC; ext 0x40: SrcID,
        // no security, rxAfterTx, from the GPD.
        assert!(gpdf_triggers_reply(&gpdf(0x8C, 0x40, SRC), SRC));
        // Auto-commissioning bit set: still a data GPDF.
        assert!(gpdf_triggers_reply(&gpdf(0xCC, 0x40, SRC), SRC));
    }

    #[test]
    fn everything_else_does_not_trigger() {
        assert!(!gpdf_triggers_reply(&gpdf(0x8C, 0x40, SRC), SRC ^ 1));
        // No rxAfterTx.
        assert!(!gpdf_triggers_reply(&gpdf(0x8C, 0x00, SRC), SRC));
        // Protected (security level 3).
        assert!(!gpdf_triggers_reply(&gpdf(0x8C, 0x58, SRC), SRC));
        // Towards the GPD (our own reply).
        assert!(!gpdf_triggers_reply(&gpdf(0x8C, 0xC0, SRC), SRC));
        // ApplicationID 2 (IEEE).
        assert!(!gpdf_triggers_reply(&gpdf(0x8C, 0x42, SRC), SRC));
        // Maintenance frame type.
        assert!(!gpdf_triggers_reply(&gpdf(0x8D, 0x40, SRC), SRC));
        // Zigbee NWK (protocol version 2).
        assert!(!gpdf_triggers_reply(&gpdf(0x88, 0x40, SRC), SRC));
        // No extended NWK FC.
        assert!(!gpdf_triggers_reply(&gpdf(0x0C, 0x40, SRC), SRC));
        // Truncated, empty, a MAC ACK and a MAC command.
        assert!(!gpdf_triggers_reply(&gpdf(0x8C, 0x40, SRC)[..10], SRC));
        assert!(!gpdf_triggers_reply(&[], SRC));
        assert!(!gpdf_triggers_reply(&[0x02, 0x00, 0x2A], SRC));
        let mut command = gpdf(0x8C, 0x40, SRC);
        command[0] = 0x03;
        assert!(!gpdf_triggers_reply(&command, SRC));
        // MAC security.
        let mut secured = gpdf(0x8C, 0x40, SRC);
        secured[0] |= 0x08;
        assert!(!gpdf_triggers_reply(&secured, SRC));
    }

    #[test]
    fn mac_addressing_variants_are_skipped_correctly() {
        let [s0, s1, s2, s3] = SRC.to_le_bytes();
        // Extended source, PAN ID compression, short destination.
        let compressed =
            [0x41, 0xC8, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2, 3, 4, 5, 6, 7, 8, 0x8C, 0x40, s0, s1, s2, s3, 0xE0];
        assert!(gpdf_triggers_reply(&compressed, SRC));
        // Without PAN ID compression a source PAN ID precedes it.
        let source_pan =
            [0x01, 0xC8, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8, 0x8C, 0x40, s0, s1, s2, s3];
        assert!(gpdf_triggers_reply(&source_pan, SRC));
    }
}
