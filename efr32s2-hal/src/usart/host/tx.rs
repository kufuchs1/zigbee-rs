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
//! Each transfer is loaded on a disabled channel with its done flags clear,
//! as the vendor's drivers load one (`dma`; zigbee-rs a5d254ed did not, and
//! the SONOFF Dongle-PMG24 sent RAM instead of its second transfer). A
//! transfer that does not end within twice its line time and
//! [`STALL_MARGIN_US`] (not counting an XOFF's hold) is aborted at the next
//! write or drain, and an LDMA error aborts it at once: what the channel
//! moved is released, the rest starts again, and the fault is counted
//! ([`super::Uart::tx_faults`]). A channel that misbehaves can then lose a
//! frame, which ASH retransmits, but no longer silence the link.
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

#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none", not(feature = "uart-tx-irq"))))]
pub(super) mod dma;
#[cfg(any(test, feature = "link-model"))]
pub(super) mod model;

#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
use super::{Ring, XOFF_LIMIT_US};
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
use crate::delay::{CYCLES_PER_10_US, us_to_cycles};
#[cfg(any(
    test,
    feature = "link-model",
    all(target_arch = "arm", target_os = "none", not(feature = "uart-tx-irq"))
))]
use crate::ldma;
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

/// ASH XON: the host takes bytes again.
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
const XON: u8 = 0x11;
/// ASH XOFF: the host's receiver is full.
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
const XOFF: u8 = 0x13;

/// Slack of a transfer's deadline beyond twice its bytes' line time
/// ([`Transmitter::watch`]): longer than an MSC page erase (up to 30 ms),
/// during which a handler in flash cannot take the done interrupt.
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none", not(feature = "uart-tx-irq"))))]
pub(super) const STALL_MARGIN_US: u32 = 50_000;

/// What the transmitter drives.
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
pub(super) trait Channel {
    /// Abort the transfer of `count` bytes from ring index `from` that did
    /// not end in time ([`Transmitter::watch`]) or met an LDMA error, and
    /// leave the channel idle: the bytes it moved, at most `count`; `None`
    /// when it did end and its done interrupt is pending (the interrupt
    /// releases them).
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    fn abort(&mut self, from: usize, count: usize) -> Option<usize>;
    /// Hold (`true`) or release the output at a byte boundary.
    fn hold(&mut self, held: bool);
    /// Start sending `count` bytes from ring index `from` (the interrupt
    /// transmitter ignores both and drains the ring); whether it started
    /// (the LDMA channel refuses while it does not become idle).
    fn start(&mut self, from: usize, count: usize) -> bool;
    /// The transfer ended (its done interrupt): leave the channel idle.
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    fn stop(&mut self);
}

/// The transmitter's state, shared by the task (with the LDMA line held off,
/// [`critical_section`]) and the interrupts.
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
pub(super) struct Transmitter {
    /// Time-base cycles one character takes at the line rate
    /// ([`byte_cycles`]).
    byte_cycles: AtomicU32,
    /// Transfers the transmitter gave up on (a channel that did not become
    /// idle, a stalled transfer, an LDMA error), wrapping.
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    faults:      AtomicU32,
    /// Bytes of the transfer in flight (the DMA's); 0 when idle.
    in_flight:   AtomicUsize,
    /// The host's XOFF holds the output.
    paused:      AtomicBool,
    /// The time base's cycle stamp of that XOFF.
    paused_at:   AtomicU32,
    /// The time base's cycle stamp of the transfer in flight's start (or of
    /// the XON that released it).
    started_at:  AtomicU32,
}

#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
impl Transmitter {
    /// Time-base cycles one character takes at the line rate.
    #[cfg(any(test, feature = "link-model"))]
    pub(super) fn byte_cycles(&self) -> u32 { self.byte_cycles.load(Ordering::Relaxed) }

    /// The transfer in flight ended at cycle stamp `now`: the channel is
    /// left idle, the transfer's bytes leave the ring and the next transfer
    /// starts. The LDMA's done interrupt.
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    pub(super) fn done<const N: usize>(&self, ring: &Ring<N>, channel: &mut impl Channel, now: u32) {
        channel.stop();
        let sent = self.in_flight.swap(0, Ordering::AcqRel);
        ring.release(sent);
        self.kick_dma(ring, channel, now);
    }

    /// The LDMA stopped a channel with an error at cycle stamp `now`
    /// (`IF.ERROR`; `ours`: the transmit channel's): the transfer in flight
    /// is aborted, what it moved is released, and the rest starts again.
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    pub(super) fn error<const N: usize>(&self, ring: &Ring<N>, channel: &mut impl Channel, now: u32, ours: bool) {
        self.fault();
        if !ours {
            return;
        }
        let count = self.in_flight.load(Ordering::Acquire);
        if count != 0 {
            let sent = channel.abort(ring.tail().rem_euclid(N), count).unwrap_or(count);
            self.in_flight.store(0, Ordering::Release);
            ring.release(sent);
        }
        self.kick_dma(ring, channel, now);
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

    /// Count a transfer given up on.
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    fn fault(&self) { self.faults.fetch_add(1, Ordering::Relaxed); }

    /// Transfers given up on since boot (wrapping).
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    pub(super) fn faults(&self) -> u32 { self.faults.load(Ordering::Relaxed) }

    /// The host asked to hold (`paused`, XOFF) or release (XON) the output
    /// at cycle stamp `now`. A transfer's deadline does not count the hold.
    pub(super) fn flow(&self, paused: bool, now: u32, channel: &mut impl Channel) {
        if paused {
            self.paused_at.store(now, Ordering::Release);
        } else {
            self.started_at.store(now, Ordering::Release);
        }
        self.paused.store(paused, Ordering::Release);
        channel.hold(paused);
    }

    /// Start the next transfer of the ring at cycle stamp `now` unless one
    /// is in flight (the DMA transmitter). A held channel takes it and
    /// waits. A channel that refuses (it did not become idle) is counted;
    /// the next write or [`Self::watch`] tries again.
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    pub(super) fn kick_dma<const N: usize>(&self, ring: &Ring<N>, channel: &mut impl Channel, now: u32) {
        if self.in_flight.load(Ordering::Acquire) != 0 {
            return;
        }
        let tail = ring.tail();
        let count = chunk(tail, ring.len(), N);
        if count != 0 {
            self.in_flight.store(count, Ordering::Release);
            self.started_at.store(now, Ordering::Release);
            if !channel.start(tail.rem_euclid(N), count) {
                self.in_flight.store(0, Ordering::Release);
                self.fault();
            }
        }
    }

    /// Unmask the `TXBL` interrupt for queued bytes unless the host holds
    /// the output (the interrupt transmitter).
    #[cfg(any(test, feature = "link-model", feature = "uart-tx-irq"))]
    pub(super) fn kick_irq<const N: usize>(&self, ring: &Ring<N>, channel: &mut impl Channel) {
        if !ring.is_empty() && !self.paused() {
            channel.start(0, 0);
        }
    }

    /// An idle transmitter, not held, at 115 200 Bd until
    /// [`Self::set_rate`].
    pub(super) const fn new() -> Self {
        Self {
            byte_cycles: AtomicU32::new(byte_cycles(115_200)),
            #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
            faults: AtomicU32::new(0),
            in_flight: AtomicUsize::new(0),
            paused: AtomicBool::new(false),
            paused_at: AtomicU32::new(0),
            started_at: AtomicU32::new(0),
        }
    }

    /// The host's XOFF holds the output.
    #[cfg(any(test, feature = "link-model", feature = "uart-tx-irq"))]
    pub(super) fn paused(&self) -> bool { self.paused.load(Ordering::Acquire) }

    /// Writes after the producer queued bytes at cycle stamp `now` (the DMA
    /// transmitter, [`super::Uart::try_write`]): an XOFF past its limit is
    /// released, a stalled transfer aborted, and the next transfer starts.
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    pub(super) fn queued<const N: usize>(&self, ring: &Ring<N>, channel: &mut impl Channel, now: u32) {
        self.expire(now, channel);
        self.watch(ring, channel, now);
        self.kick_dma(ring, channel, now);
    }

    /// Forget any transfer and XOFF (the link is opened again).
    #[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
    pub(super) fn reset(&self) {
        self.in_flight.store(0, Ordering::Release);
        self.paused.store(false, Ordering::Release);
    }

    /// The line rate is `baud` (the transfers' deadlines follow it).
    pub(super) fn set_rate(&self, baud: u32) { self.byte_cycles.store(byte_cycles(baud), Ordering::Relaxed); }

    /// At cycle stamp `now`: abort the transfer in flight if it did not end
    /// within twice its bytes' line time and [`STALL_MARGIN_US`] (an XOFF's
    /// hold not counted), release what it moved and start the rest. A
    /// channel that stops moving or never raises its done interrupt must not
    /// silence the only link to the host. Whether it aborted one.
    #[cfg(any(test, feature = "link-model", not(feature = "uart-tx-irq")))]
    pub(super) fn watch<const N: usize>(&self, ring: &Ring<N>, channel: &mut impl Channel, now: u32) -> bool {
        let count = self.in_flight.load(Ordering::Acquire);
        if count == 0 || self.paused.load(Ordering::Acquire) {
            return false;
        }
        let line = count.saturating_cast::<u32>().saturating_mul(self.byte_cycles.load(Ordering::Relaxed));
        let deadline = line.saturating_mul(2).saturating_add(us_to_cycles(STALL_MARGIN_US));
        if now.wrapping_sub(self.started_at.load(Ordering::Acquire)) < deadline {
            return false;
        }
        let Some(sent) = channel.abort(ring.tail().rem_euclid(N), count) else {
            return false;
        };
        self.in_flight.store(0, Ordering::Release);
        ring.release(sent);
        self.fault();
        self.kick_dma(ring, channel, now);
        true
    }
}

/// Time-base cycles one 8N1 character (ten bits) takes at `baud`, rounded
/// up.
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
const fn byte_cycles(baud: u32) -> u32 {
    // Ten bits of 1/baud s: 10 * HCLK / baud = CYCLES_PER_10_US * 10^6 / baud.
    let per_second = u64::from(CYCLES_PER_10_US).strict_mul(1_000_000);
    per_second.div_ceil(if baud == 0 { 1 } else { u64::from(baud) }).saturating_cast()
}

/// Bytes of the next transfer from free-running ring index `tail` with `len`
/// bytes queued in a ring of `ring` bytes: up to the ring's end, at most
/// [`ldma::MAX_XFER`].
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none", not(feature = "uart-tx-irq"))))]
const fn chunk(tail: usize, len: usize, ring: usize) -> usize {
    let to_end = ring.strict_sub(tail.rem_euclid(ring));
    let count = if len < to_end { len } else { to_end };
    if count < ldma::MAX_XFER { count } else { ldma::MAX_XFER }
}

/// The host's last flow-control byte in `bytes`: `Some(true)` for XOFF,
/// `Some(false)` for XON, `None` without either.
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none")))]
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
#[cfg(any(test, feature = "link-model", all(target_arch = "arm", target_os = "none", feature = "uart-tx-irq")))]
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
