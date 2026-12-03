//! Minimal hardware boundary for an IEEE 802.15.4 radio.
//!
//! The items are re-exported at the crate root under the names the rest of
//! the stack uses for them: [`Radio`] as `RadioPhy`, [`Error`] as
//! `PhyError`, [`AddressFilter`] as `PhyAddressFilter`, [`Capabilities`] as
//! `PhyCapabilities` and [`RxFrame`] as `PhyRxFrame`.

use crate::TxOffload;
#[cfg(feature = "timed-tx")] use crate::gp_reply;
use core::future::{self, Future};
use zigbee_types::{IeeeAddress, MacAddress, PanId, ShortAddress};

/// Bit 7 of [`RxFrame`]'s length byte:
/// [`RxFrame::acked_without_frame_pending`].
const ACKED_WITHOUT_FP: u8 = 0x80;
/// Maximum MAC frame length excluding the two-byte FCS.
pub const MAX_PHY_FRAME_LEN: usize = 125;
/// RSSI reported for a received frame whose PHY does not measure it
/// (`rx-rssi`): [`RxFrame::rssi_dbm`] and `MacFrame::rssi_dbm` carry the
/// received signal strength of the frame in dBm, or this value.
///
/// Measured by the EFR32 Series 2 PHY (the RX trailer through the HAL);
/// every other backend reports this value.
#[cfg(feature = "rx-rssi")]
pub const RSSI_UNKNOWN_DBM: i8 = -128;
const _: () = assert!(
    MAX_PHY_FRAME_LEN < ACKED_WITHOUT_FP.widen(),
    "the flag bit of the length byte lies above every frame length"
);

/// Address filter programmed into PHYs with hardware filtering or auto-ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AddressFilter {
    /// `macExtendedAddress`: the node's IEEE address.
    pub extended_address: IeeeAddress,
    /// `macPanId`: the PAN the node belongs to.
    pub pan_id:           PanId,
    /// `macShortAddress`: the node's network address.
    pub short_address:    ShortAddress,
}

/// Matching Imm-Ack observed for an acknowledged transmission.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AckResult {
    /// Frame Pending bit of the received ACK.
    pub frame_pending: bool,
}

/// Optional hardware features exposed to the software MAC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Capabilities {
    /// The PHY can discard frames that do not match the configured addresses.
    pub hardware_address_filter: bool,
    /// Matching ACK-request frames are acknowledged by hardware.
    pub hardware_auto_ack:       bool,
    /// Maximum supported transmit power in dBm.
    pub tx_power_max:            i8,
    /// Minimum supported transmit power in dBm.
    pub tx_power_min:            i8,
}

/// PHY-level operation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A single clear-channel assessment found the channel busy.
    ChannelBusy,
    /// The received frame failed its FCS check.
    CrcFailed,
    /// The frame exceeds the IEEE 802.15.4 PSDU limit.
    FrameTooLong,
    /// The radio peripheral, DMA engine, or calibration failed.
    Hardware,
    /// The requested channel is invalid or unsupported.
    InvalidChannel,
    /// A timed transmission ([`Radio::transmit_at`]) could not start at
    /// its instant: the instant had passed, or lay further ahead than the
    /// PHY waits. Nothing was sent.
    #[cfg(feature = "timed-tx")]
    Missed,
    /// The operation is not implemented by this PHY.
    Unsupported,
}

/// How a `hardware_auto_ack` parent PHY reports the Frame Pending decision
/// of the ACK it sent to each MAC Data Request ([`Radio::POLL_ACK_REPORT`]).
///
/// The parent MAC reports a decision only for a poll that requested an ACK,
/// named this node exactly, arrived with the address filter on (not
/// promiscuous) and that [`crate::ack_pending::data_request_source`]
/// recognises. A mark that may be wrong, even in a race, makes a PHY
/// [`Self::Unknown`]: a value is never reported as known when it can be
/// wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PollAckReport {
    /// Every such poll it delivers is marked exactly: marked FP = 0,
    /// unmarked FP = 1. A poll whose decision the PHY lost is dropped, not
    /// delivered.
    Exact,
    /// A marked poll was acknowledged with Frame Pending = 0; an unmarked
    /// poll may have had either.
    MarkedClear,
    /// Every poll's decision is unknown (marks still hold frames back).
    Unknown,
}

/// FCS-validated MAC bytes received from the PHY: the first
/// [`Self::len`] bytes of its buffer hold the MAC header and payload without
/// the two-byte FCS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RxFrame {
    /// The received bytes, valid up to the length.
    data:      [u8; MAX_PHY_FRAME_LEN],
    /// Length (bits 6..0) and [`Self::acked_without_frame_pending`] (bit 7,
    /// [`ACKED_WITHOUT_FP`]): the flag costs no byte in every receive queue.
    len:       u8,
    /// IEEE 802.15.4 LQI normalized to `0..=255` (larger is better).
    lqi:       u8,
    /// Received signal strength in dBm (`rx-rssi`).
    #[cfg(feature = "rx-rssi")]
    rssi_dbm:  i8,
    /// [`crate::PlatformServices::monotonic_micros`] at the last octet
    /// (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    rx_end_us: u32,
}

impl RxFrame {
    /// An empty frame for fixed-capacity queues and lab receive buffers.
    pub const EMPTY: Self = Self {
        data: [0; MAX_PHY_FRAME_LEN],
        len: 0,
        lqi: 0,
        #[cfg(feature = "rx-rssi")]
        rssi_dbm: RSSI_UNKNOWN_DBM,
        #[cfg(feature = "timed-tx")]
        rx_end_us: 0,
    };

    /// The frame is a MAC Data Request that the PHY's hardware or interrupt
    /// auto-ACK acknowledged with Frame Pending = 0 (`hardware_auto_ack`
    /// PHYs that report it). The child turned its receiver off after that
    /// ACK (IEEE 802.15.4-2015 6.7.3), so this poll must not be answered
    /// with a frame queued since: it waits for the next poll, see
    /// [`crate::MlmeDataRequestIndication::acked_without_frame_pending`].
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn acked_without_frame_pending(&self) -> bool { self.len & ACKED_WITHOUT_FP != 0 }

    /// The received MAC header and payload, without the FCS.
    #[inline]
    #[must_use = "the bytes are only read"]
    pub fn as_slice(&self) -> &[u8] { self.data.get(..self.len()).unwrap_or_default() }

    /// Writable storage for a PHY that copies its received bytes in pieces
    /// (for example word by word from a FIFO). Commit them with
    /// [`Self::set_len`].
    #[inline]
    pub const fn buffer_mut(&mut self) -> &mut [u8; MAX_PHY_FRAME_LEN] { &mut self.data }

    /// A received frame holding `data` (without FCS), received with `lqi`.
    ///
    /// # Errors
    ///
    /// [`Error::FrameTooLong`] when `data` is longer than
    /// [`MAX_PHY_FRAME_LEN`].
    #[inline]
    pub fn from_slice(data: &[u8], lqi: u8) -> Result<Self, Error> {
        let mut frame = Self::EMPTY;
        frame.set(data, lqi)?;
        Ok(frame)
    }

    /// Whether the frame holds no byte.
    #[inline]
    #[must_use = "the length is only read"]
    pub const fn is_empty(&self) -> bool { self.len() == 0 }

    /// Number of received bytes (without FCS).
    #[inline]
    #[must_use = "the length is only read"]
    pub const fn len(&self) -> usize { (self.len & !ACKED_WITHOUT_FP).widen() }

    /// IEEE 802.15.4 LQI normalized to `0..=255` (larger is better);
    /// backends with another hardware scale convert first, see
    /// [`crate::lqi`].
    #[inline]
    #[must_use = "the LQI is only read"]
    pub const fn lqi(&self) -> u8 { self.lqi }

    /// Received signal strength of the frame in dBm, or
    /// [`RSSI_UNKNOWN_DBM`] where the PHY does not measure it (`rx-rssi`).
    #[cfg(feature = "rx-rssi")]
    #[inline]
    #[must_use = "the RSSI is only read"]
    pub const fn rssi_dbm(&self) -> i8 { self.rssi_dbm }

    /// [`crate::PlatformServices::monotonic_micros`] at the last octet
    /// (`timed-tx`, [`Radio::TIMED_TX`] PHYs; 0 otherwise). [`Self::set`]
    /// and [`Self::set_len`] clear it, so the PHY records it after them.
    #[cfg(feature = "timed-tx")]
    #[inline]
    #[must_use = "the time is only read"]
    pub const fn rx_end_us(&self) -> u32 { self.rx_end_us }

    /// Overwrite this frame in place with `data` and `lqi`.
    ///
    /// Used by [`Radio::receive`] implementations to fill the caller's
    /// buffer without building a temporary frame.
    ///
    /// # Errors
    ///
    /// [`Error::FrameTooLong`] when `data` is longer than
    /// [`MAX_PHY_FRAME_LEN`]; the frame is then left unchanged.
    #[inline]
    pub fn set(&mut self, data: &[u8], lqi: u8) -> Result<(), Error> {
        self.data.get_mut(..data.len()).ok_or(Error::FrameTooLong)?.copy_from_slice(data);
        self.set_len(data.len(), lqi)
    }

    /// Record [`Self::acked_without_frame_pending`]. [`Self::set`] and
    /// [`Self::set_len`] clear it, so the PHY records it after them.
    #[inline]
    pub const fn set_acked_without_frame_pending(&mut self, acked_without: bool) {
        if acked_without {
            self.len |= ACKED_WITHOUT_FP;
        } else {
            self.len &= !ACKED_WITHOUT_FP;
        }
    }

    /// Commit `len` bytes previously written through [`Self::buffer_mut`].
    ///
    /// # Errors
    ///
    /// [`Error::FrameTooLong`] when `len` exceeds [`MAX_PHY_FRAME_LEN`]; the
    /// frame is then left unchanged.
    #[inline]
    pub const fn set_len(&mut self, len: usize, lqi: u8) -> Result<(), Error> {
        if len > MAX_PHY_FRAME_LEN {
            return Err(Error::FrameTooLong);
        }
        self.len = len.truncate();
        self.lqi = lqi;
        #[cfg(feature = "timed-tx")]
        self.set_rx_end_us(0);
        Ok(())
    }

    /// Record the received signal strength of the frame (`rx-rssi`).
    #[cfg(feature = "rx-rssi")]
    #[inline]
    pub const fn set_rssi_dbm(&mut self, rssi_dbm: i8) { self.rssi_dbm = rssi_dbm; }

    /// Record the end-of-frame receive time (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    pub const fn set_rx_end_us(&mut self, rx_end_us: u32) { self.rx_end_us = rx_end_us; }
}

/// MAC PIB transmit parameters handed to a [`crate::FullTx`] PHY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxParams {
    /// `macMaxBE`: the largest backoff exponent.
    pub max_be:            u8,
    /// `macMaxCSMABackoffs`: backoffs before a channel-access failure.
    pub max_csma_backoffs: u8,
    /// Retransmissions after the first attempt when an ACK is requested.
    pub max_frame_retries: u8,
    /// `macMinBE`: the first backoff exponent.
    pub min_be:            u8,
}

/// Single-radio IEEE 802.15.4 hardware interface.
///
/// This trait deliberately excludes PIB state, CSMA-CA backoff policy, scan
/// protocol, association, polling, and frame retries. Those belong in the
/// shared software MAC. Platform clock, delay, and entropy remain a separate
/// [`crate::PlatformServices`] bound on that software MAC.
///
/// # Optional hardware offload and policy hooks
///
/// The transmit path is selected by the required [`Radio::Tx`] marker
/// type. Every other item after the required methods has a default that
/// preserves the pure-software behaviour. They are associated types,
/// constants or provided methods, never runtime flags or `dyn` dispatch, so a
/// PHY compiles to exactly the path it selects. See
/// `docs/book/src/advanced/soft-mac-porting.md` for the porting contract.
pub trait Radio {
    /// `phyTransmitPower` (dBm) that an `MLME-RESET` with default PIB
    /// restores. The IEEE default is 0 dBm; a backend whose product range
    /// was characterised at a different default overrides it. The value
    /// must be inside the PHY's advertised TX power range.
    const DEFAULT_TX_POWER_DBM: i8 = 0;

    /// How exactly this `hardware_auto_ack` PHY's marks
    /// ([`RxFrame::acked_without_frame_pending`]) report each poll's ACK
    /// decision, for [`crate::MlmeDataRequestIndication::ack_frame_pending`].
    /// The software ACK path knows its own decision and ignores it.
    const POLL_ACK_REPORT: PollAckReport = PollAckReport::Unknown;

    /// After a short-source Data Request returns no frame, repeat the poll
    /// once with the extended source address.
    ///
    /// Some parents (`EmberZNet`) queue a Rejoin Response or Transport-Key by
    /// the child's EUI-64, which only an extended-source Data Request
    /// retrieves. The second poll costs airtime on every poll, so it is
    /// opt-in per backend.
    const POLL_EXTENDED_FALLBACK: bool = false;

    /// How long a poll waits for the parent's indirect frame after an ACK
    /// with Frame Pending set, in microseconds.
    const POLL_RESPONSE_WAIT_US: u32 = 30_000;

    /// Whether [`Self::transmit_at`] is implemented and every received
    /// frame carries [`RxFrame::rx_end_us`] (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    const TIMED_TX: bool = false;

    /// Transmit-path offload level: [`crate::SoftwareTx`] (software CSMA-CA,
    /// ACK wait and retries), [`crate::AckWaitTx`] or [`crate::FullTx`].
    ///
    /// The software MAC selects its transmit path by this type, so only the
    /// selected path is compiled and its future is exactly as large as that
    /// path needs.
    type Tx: TxOffload;

    /// Arm `frame` (a MAC frame without FCS) to start `offset_us` after the
    /// end of the next received frame [`gp_reply::gpdf_triggers_reply`]
    /// accepts for `src_id`, from the radio's own interrupts (`timed-tx`).
    /// Replaces an armed frame.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] by default; a PHY that arms replies reports
    /// a frame it cannot hold.
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn arm_gp_reply(&mut self, _src_id: u32, _frame: &[u8], _offset_us: u32) -> Result<(), Error> {
        Err(Error::Unsupported)
    }

    /// Return the optional hardware features implemented by this PHY.
    fn capabilities(&self) -> Capabilities;

    /// Forget every armed Frame Pending source (MLME-RESET).
    #[inline]
    fn clear_ack_frame_pending(&mut self) {}

    /// `phyTransmitPower` (dBm) that an `MLME-RESET` with default PIB
    /// restores on this instance: [`Self::DEFAULT_TX_POWER_DBM`] unless the
    /// PHY's runtime configuration (an RF front-end module) defines it.
    #[inline]
    fn default_tx_power_dbm(&self) -> i8 { Self::DEFAULT_TX_POWER_DBM }

    /// Cancel an armed reply (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn disarm_gp_reply(&mut self) {}

    /// Perform energy detection for `duration_us`.
    ///
    /// The result follows the IEEE 802.15.4 ED scale: 0 is the receiver floor,
    /// 255 is the maximum detectable energy, and larger values always mean
    /// more channel energy.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] when the radio failed to measure, or
    /// [`Error::Unsupported`] for a PHY without energy detection.
    fn energy_detect(&mut self, duration_us: u32) -> impl Future<Output = Result<u8, Error>>;

    /// Data-poll response window in microseconds: how long
    /// [`SoftMacCore`](crate::SoftMacCore)'s data poll listens after an ACK
    /// with Frame Pending set.
    ///
    /// Defaults to [`Self::POLL_RESPONSE_WAIT_US`]. A backend may expose a
    /// product-configured value; association polls keep the constant.
    #[inline]
    fn poll_response_wait_us(&self) -> u32 { Self::POLL_RESPONSE_WAIT_US }

    /// Receive one valid MAC frame within `timeout_us` into `frame`.
    ///
    /// Returns `Ok(true)` when `frame` holds a received frame and `Ok(false)`
    /// on timeout. The bytes exclude the FCS; the PHY must validate it before
    /// returning. Fill `frame` in place ([`RxFrame::set`] or
    /// [`RxFrame::buffer_mut`] + [`RxFrame::set_len`]); its contents are
    /// unspecified unless this returns `Ok(true)`. `frame` is the software
    /// MAC's retained-frame slot, so the received bytes are never copied
    /// through the stack. Dropping this future before completion must leave
    /// the radio usable by subsequent PHY operations.
    ///
    /// # Errors
    ///
    /// The PHY's receive failure, such as [`Error::Hardware`].
    fn receive(&mut self, timeout_us: u32, frame: &mut RxFrame) -> impl Future<Output = Result<bool, Error>>;

    /// Send an immediate ACK without CCA.
    ///
    /// The PHY owns the turnaround-critical path and must begin transmission
    /// within the IEEE 802.15.4 ACK timing window. The software MAC must not
    /// call this method when `hardware_auto_ack` is true.
    ///
    /// # Errors
    ///
    /// A backend with hardware auto-ACK may return [`Error::Unsupported`];
    /// otherwise the PHY's transmit failure.
    fn send_ack(&mut self, sequence: u8, frame_pending: bool) -> impl Future<Output = Result<(), Error>>;

    /// Arm or clear the Frame Pending bit that a **hardware / ISR**
    /// auto-ACK sends in reply to a Data Request from `source`.
    ///
    /// Called by a parent-role [`crate::SoftMacCore`] only when
    /// `capabilities().hardware_auto_ack` is set; software-ACK PHYs receive
    /// the bit as the `frame_pending` argument of [`Self::send_ack`] instead.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] by default; a PHY whose table is full returns
    /// [`Error::Hardware`].
    #[inline]
    fn set_ack_frame_pending(&mut self, _source: &MacAddress, _pending: bool) -> Result<(), Error> {
        Err(Error::Unsupported)
    }

    /// Configure or disable hardware address filtering and auto-ACK matching.
    ///
    /// Software-only implementations may ignore `filter` when both related
    /// capability flags are false.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] when the radio could not be programmed.
    fn set_address_filter(&mut self, filter: Option<AddressFilter>) -> Result<(), Error>;

    /// Select an IEEE 802.15.4 channel.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidChannel`] for a channel the PHY does not support, or
    /// [`Error::Hardware`] when the radio failed to retune.
    fn set_channel(&mut self, channel: u8) -> Result<(), Error>;

    /// Follow `macRxOnWhenIdle`: keep the receiver (and its ISR receive /
    /// auto-ACK path) armed between MAC operations when `enabled`.
    ///
    /// Called whenever the PIB attribute changes and with every full
    /// configuration (construction, reset, [`Self::wake`]). PHYs that only
    /// receive inside [`Self::receive`] keep the no-op default.
    #[inline]
    fn set_rx_on_when_idle(&mut self, _enabled: bool) {}

    /// Set transmit power in dBm.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a power outside the PHY's range, or
    /// [`Error::Hardware`] when the radio could not be programmed.
    fn set_tx_power(&mut self, dbm: i8) -> Result<(), Error>;

    /// Put the transceiver into its lowest-power idle state between
    /// sleepy-device poll windows. The next PHY operation, or
    /// [`Self::wake`], must make it usable again.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] when the radio could not be put to sleep.
    #[inline]
    fn sleep(&mut self) -> Result<(), Error> { Ok(()) }

    /// Outcome of the last triggered reply, once (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn take_gp_reply_outcome(&mut self) -> Option<gp_reply::Outcome> { None }

    /// Transmit one MAC frame (without FCS) so that its first preamble
    /// symbol goes on air at `at_us`
    /// ([`crate::PlatformServices::monotonic_micros`] time), without CCA and
    /// without waiting for an ACK (`timed-tx`).
    ///
    /// Used for transmissions into a receive window the peer opens at a
    /// fixed offset after its own frame, e.g. a Green Power proxy answering
    /// a GPD's `rxAfterTx` GPDF (GP 1.1 A.1.5.2.1, gpTxOffset).
    ///
    /// # Errors
    ///
    /// [`Error::Missed`] without transmitting when `at_us` has already
    /// passed by more than the PHY's start tolerance or lies further ahead
    /// than it is prepared to wait; the PHY documents both bounds.
    /// [`Error::ChannelBusy`] when the radio itself refused until that
    /// tolerance passed. [`Error::Unsupported`] by default.
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn transmit_at(&mut self, _frame: &[u8], _at_us: u32) -> impl Future<Output = Result<(), Error>> {
        future::ready(Err(Error::Unsupported))
    }

    /// [`crate::FullTx`]: complete unslotted CSMA-CA and, when
    /// `ack_requested`, ACK wait with up to `params.max_frame_retries`
    /// retransmissions.
    ///
    /// Returns `Ok(Some(ack))` for an acknowledged frame, `Ok(None)` for a
    /// sent frame without an ACK request **or** when every retransmission
    /// went unacknowledged (the software MAC distinguishes the two by
    /// `ack_requested`).
    ///
    /// # Errors
    ///
    /// [`Error::ChannelBusy`] for a channel-access failure after
    /// `params.max_csma_backoffs`; [`Error::Unsupported`] by default.
    #[inline]
    fn transmit_offloaded(
        &mut self,
        _frame: &[u8],
        _ack_requested: bool,
        _params: TxParams,
    ) -> impl Future<Output = Result<Option<AckResult>, Error>> {
        future::ready(Err(Error::Unsupported))
    }

    /// Perform exactly one CCA and transmit one MAC frame if the channel is
    /// clear.
    ///
    /// `frame` excludes the FCS; the PHY must append it.
    ///
    /// # Errors
    ///
    /// A busy CCA is reported as [`Error::ChannelBusy`] so the software MAC
    /// can apply its own backoff and retry policy.
    fn try_transmit(&mut self, frame: &[u8]) -> impl Future<Output = Result<(), Error>>;

    /// [`crate::AckWaitTx`]: one CCA + TX, then wait for the matching
    /// Imm-Ack in the ISR / radio core.
    ///
    /// Returns `Ok(Some(ack))` for the matching ACK and `Ok(None)` when the
    /// ACK window closed without one. Non-ACK frames received inside the
    /// window must stay available to later [`Self::receive`] calls (and be
    /// acknowledged by the PHY when `hardware_auto_ack` is set).
    ///
    /// # Errors
    ///
    /// [`Error::ChannelBusy`] for a busy CCA; [`Error::Unsupported`] by
    /// default.
    #[inline]
    fn try_transmit_acknowledged(&mut self, _frame: &[u8]) -> impl Future<Output = Result<Option<AckResult>, Error>> {
        future::ready(Err(Error::Unsupported))
    }

    /// Restore clocks, calibration and radio state after [`Self::sleep`] or a
    /// retained low-power mode. The software MAC re-applies channel, TX
    /// power and address filter afterwards.
    ///
    /// # Errors
    ///
    /// [`Error::Hardware`] when the radio could not be restored.
    #[inline]
    fn wake(&mut self) -> Result<(), Error> { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem;

    #[test]
    fn received_frame_owns_fcs_free_bytes() {
        let frame = assert_ok!(RxFrame::from_slice(&[0x61, 0x88, 0x2A], 173));
        assert_eq!(frame.as_slice(), [0x61, 0x88, 0x2A]);
        assert_eq!(frame.len(), 3);
        assert_eq!(frame.lqi(), 173);
    }

    /// The FP = 0 flag shares the length byte: lengths stay exact up to the
    /// longest frame, and refilling the frame clears the flag.
    #[test]
    fn the_poll_ack_flag_rides_in_the_length_byte() {
        let poll = [0x63, 0x88, 0x42, 0x62, 0x1A, 0x00, 0x00, 0x5B, 0x3C, 0x04];
        let mut frame = assert_ok!(RxFrame::from_slice(&poll, 200));
        assert!(!frame.acked_without_frame_pending());
        frame.set_acked_without_frame_pending(true);
        assert!(frame.acked_without_frame_pending());
        assert_eq!(frame.as_slice(), poll);
        assert_eq!(frame.len(), poll.len());
        assert_eq!(frame.set(&[0_u8; MAX_PHY_FRAME_LEN], 10), Ok(()));
        assert!(!frame.acked_without_frame_pending());
        frame.set_acked_without_frame_pending(true);
        assert_eq!(frame.len(), MAX_PHY_FRAME_LEN);
        assert_eq!(frame.set_len(0, 0), Ok(()));
        assert!(frame.is_empty() && !frame.acked_without_frame_pending());
        frame.set_acked_without_frame_pending(true);
        assert!(frame.is_empty());
        frame.set_acked_without_frame_pending(false);
        assert!(!frame.acked_without_frame_pending());
        // No byte for the flag: data, length and LQI only (receive queues
        // hold many frames; a TLSR8258 stack gate caught one more byte).
        if !cfg!(feature = "rx-rssi") && !cfg!(feature = "timed-tx") {
            assert_eq!(mem::size_of::<RxFrame>(), MAX_PHY_FRAME_LEN + 2);
        }
    }

    #[test]
    fn received_frame_is_filled_in_place() {
        let mut frame = assert_ok!(RxFrame::from_slice(&[1, 2, 3, 4], 9));
        assert_eq!(frame.set(&[0x61, 0x88], 200), Ok(()));
        assert_eq!((frame.as_slice(), frame.lqi()), (&[0x61, 0x88][..], 200));
        assert_eq!(frame.set(&[0; MAX_PHY_FRAME_LEN + 1], 0), Err(Error::FrameTooLong));
        assert_eq!((frame.as_slice(), frame.lqi()), (&[0x61, 0x88][..], 200));

        *assert_some!(frame.buffer_mut().first_chunk_mut::<3>()) = [7, 8, 9];
        assert_eq!(frame.set_len(3, 50), Ok(()));
        assert_eq!((frame.as_slice(), frame.lqi()), (&[7, 8, 9][..], 50));
        assert_eq!(frame.set_len(MAX_PHY_FRAME_LEN + 1, 0), Err(Error::FrameTooLong));
    }

    #[test]
    fn received_frame_rejects_psdu_larger_than_125_bytes() {
        assert_eq!(RxFrame::from_slice(&[0; MAX_PHY_FRAME_LEN + 1], 0), Err(Error::FrameTooLong));
    }
}
