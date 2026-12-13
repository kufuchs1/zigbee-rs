//! The host link's transmitter and the host's XON/XOFF.
//!
//! # LDMA (default)
//!
//! LDMA channel [`super::HOST_TX_CHANNEL`] moves the transmit ring into
//! `TXDATA`, one byte per USART0 `TXBL` request (`LDMAXBAR` `USART0TXBL`), with
//! no interrupt per byte. Each transfer is one memory-to-peripheral descriptor
//! in RAM over the queued bytes up to the ring's end (at most
//! [`ldma::MAX_XFER`]); its done interrupt releases those bytes and starts
//! the next transfer ([`Transmitter::done`]), and [`super::Uart::try_write`]
//! starts one when the channel is idle. The descriptor and the ring live in
//! RAM, so queued output keeps flowing while an MSC page erase stalls the
//! CPU's instruction fetches (the interrupt that chains the next transfer
//! then runs after the erase).
//!
//! # Interrupts (feature `uart-tx-irq`)
//!
//! The `USART0_TX` interrupt writes one byte per `TXBL` (the earlier
//! transmitter, kept as an A/B fallback): output stalls during an erase.
//!
//! # XON/XOFF
//!
//! ASH stuffs `0x11` and `0x13` out of its frames, so on the wire they only
//! mean XON and XOFF. The interrupts that wake the receiver (the idle line
//! [`super::RX_IDLE_BAUDS`] after a burst, and the receive DMA's quarter)
//! scan the newly received bytes for them ([`flow_request`]); the last one
//! decides. XOFF holds the transmitter at a byte boundary: the channel's
//! requests are disabled (`LDMA_REQDIS`, the transfer stays loaded; `CHDIS`
//! would abort it), or the `TXBL` interrupt is masked. XON releases it. At
//! 921 600 Bd the idle interrupt comes four characters after the XOFF, so
//! at most six to eight bytes follow it (those, the interrupt latency and the
//! USART's two-byte buffer), instead of up to the whole ring and the rest of
//! a frame when only the ASH session honoured it between frames.
//!
//! Caveat: the scanning interrupts run from flash. During an MSC page erase
//! (about 12 to 30 ms) the LDMA keeps sending while an XOFF goes unseen, up
//! to about 1.1 KB at 12 ms and 2.8 KB at 30 ms at 921 600 Bd. bellows never
//! sends XOFF; a USB bridge or tty layer would only if its buffer filled, and
//! the bytes it then drops are recovered by ASH (NAK, retransmission).
//!
//! An XOFF holds at most [`super::XOFF_LIMIT_US`]: a corrupted byte that reads
//! as XOFF must not silence the only link to the host (a reset request from
//! the host would never be answered). The limit is checked whenever the link
//! writes ([`Transmitter::expire`]); ASH writes at least an ACK for every
//! frame the host retransmits.

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
use super::{Ring, XOFF_LIMIT_US};
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
use crate::delay::us_to_cycles;
#[cfg(any(test, all(target_arch = "arm", target_os = "none", not(feature = "uart-tx-irq"))))]
use crate::ldma;
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

/// ASH XON: the host takes bytes again.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const XON: u8 = 0x11;
/// ASH XOFF: the host's receiver is full.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const XOFF: u8 = 0x13;

/// What the transmitter drives.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
pub(super) trait Channel {
    /// Hold (`true`) or release the output at a byte boundary.
    fn hold(&mut self, held: bool);
    /// Start sending `count` bytes from ring index `from` (the interrupt
    /// transmitter ignores both and drains the ring).
    fn start(&mut self, from: usize, count: usize);
}

/// The transmitter's state, shared by the task (with the LDMA line held off,
/// [`critical_section`]) and the interrupts.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
pub(super) struct Transmitter {
    /// Bytes of the transfer in flight (the DMA's); 0 when idle.
    in_flight: AtomicUsize,
    /// The host's XOFF holds the output.
    paused:    AtomicBool,
    /// The time base's cycle stamp of that XOFF.
    paused_at: AtomicU32,
}

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
impl Transmitter {
    /// The transfer in flight ended: its bytes leave the ring and the next
    /// transfer starts. The LDMA's done interrupt.
    #[cfg(any(test, not(feature = "uart-tx-irq")))]
    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    pub(super) fn done<const N: usize>(&self, ring: &Ring<N>, channel: &mut impl Channel) {
        let sent = self.in_flight.swap(0, Ordering::AcqRel);
        ring.release(sent);
        self.kick_dma(ring, channel);
    }

    /// An XOFF that held longer than [`XOFF_LIMIT_US`] at cycle stamp `now`
    /// is released; whether it was.
    pub(super) fn expire(&self, now: u32, channel: &mut impl Channel) -> bool {
        let expired = self.paused.load(Ordering::Acquire)
            && now.wrapping_sub(self.paused_at.load(Ordering::Acquire)) >= us_to_cycles(XOFF_LIMIT_US);
        if expired {
            self.flow(false, now, channel);
        }
        expired
    }

    /// The host asked to hold (`paused`, XOFF) or release (XON) the output
    /// at cycle stamp `now`.
    pub(super) fn flow(&self, paused: bool, now: u32, channel: &mut impl Channel) {
        if paused {
            self.paused_at.store(now, Ordering::Release);
        }
        self.paused.store(paused, Ordering::Release);
        channel.hold(paused);
    }

    /// Start the next transfer of the ring unless one is in flight (the DMA
    /// transmitter). A held channel takes it and waits.
    #[cfg(any(test, not(feature = "uart-tx-irq")))]
    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    pub(super) fn kick_dma<const N: usize>(&self, ring: &Ring<N>, channel: &mut impl Channel) {
        if self.in_flight.load(Ordering::Acquire) != 0 {
            return;
        }
        let tail = ring.tail();
        let count = chunk(tail, ring.len(), N);
        if count != 0 {
            self.in_flight.store(count, Ordering::Release);
            channel.start(tail.rem_euclid(N), count);
        }
    }

    /// Unmask the `TXBL` interrupt for queued bytes unless the host holds
    /// the output (the interrupt transmitter).
    #[cfg(any(test, feature = "uart-tx-irq"))]
    pub(super) fn kick_irq<const N: usize>(&self, ring: &Ring<N>, channel: &mut impl Channel) {
        if !ring.is_empty() && !self.paused() {
            channel.start(0, 0);
        }
    }

    /// An idle transmitter, not held.
    pub(super) const fn new() -> Self {
        Self { in_flight: AtomicUsize::new(0), paused: AtomicBool::new(false), paused_at: AtomicU32::new(0) }
    }

    /// The host's XOFF holds the output.
    #[cfg(any(test, feature = "uart-tx-irq"))]
    pub(super) fn paused(&self) -> bool { self.paused.load(Ordering::Acquire) }

    /// Forget any transfer and XOFF (the link is opened again).
    pub(super) fn reset(&self) {
        self.in_flight.store(0, Ordering::Release);
        self.paused.store(false, Ordering::Release);
    }
}

/// Bytes of the next transfer from free-running ring index `tail` with `len`
/// bytes queued in a ring of `ring` bytes: up to the ring's end, at most
/// [`ldma::MAX_XFER`].
#[cfg(any(test, all(target_arch = "arm", target_os = "none", not(feature = "uart-tx-irq"))))]
const fn chunk(tail: usize, len: usize, ring: usize) -> usize {
    let to_end = ring.strict_sub(tail.rem_euclid(ring));
    let count = if len < to_end { len } else { to_end };
    if count < ldma::MAX_XFER { count } else { ldma::MAX_XFER }
}

/// The host's last flow-control byte in `bytes`: `Some(true)` for XOFF,
/// `Some(false)` for XON, `None` without either.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
pub(super) fn flow_request(bytes: impl Iterator<Item = u8>) -> Option<bool> {
    bytes
        .filter_map(|byte| match byte {
            XOFF => Some(true),
            XON => Some(false),
            _ => None,
        })
        .last()
}

/// The interrupt transmitter's `TXBL` service: while `room` reports space
/// in the USART and the host does not hold the output (`paused`), move a
/// byte from `ring` to `write`. Whether the `TXBL` interrupt stays enabled
/// (bytes wait and the output is not held).
#[cfg(any(test, all(target_arch = "arm", target_os = "none", feature = "uart-tx-irq")))]
pub(super) fn service_irq<const N: usize>(
    ring: &Ring<N>,
    paused: bool,
    mut room: impl FnMut() -> bool,
    mut write: impl FnMut(u8),
) -> bool {
    if paused {
        return false;
    }
    while room() {
        let Some(byte) = ring.pop() else { return false };
        write(byte);
    }
    true
}

#[cfg(test)] mod tests;
