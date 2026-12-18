//! LDMA channel [`ldma::HOST_TX_CHANNEL`] as the transmitter's [`Channel`]:
//! one memory-to-peripheral descriptor per transfer, loaded the way the
//! vendor's drivers load a channel again.
//!
//! # Loading a transfer
//!
//! A channel whose last descriptor (no link) is done stays enabled
//! (`CHSTATUS`) with its `CHDONE` bit set until `CHDIS` disables it. GSDK's
//! Gecko bootloader UART driver, which the dongle's own bootloader runs for
//! its XMODEM menu on this USART with an LDMA transmit channel, disables the
//! channel and clears `CHDONE` before it loads the next transfer, and
//! `LDMA_StartTransfer` clears `CHDONE` before every `LINKLOAD`. zigbee-rs
//! a5d254ed loaded each transfer with `LINK` and `LINKLOAD` alone. On the
//! SONOFF Dongle-PMG24 (pmg24 025b670) the first transfer after boot (the
//! RSTACK, on the channel `open` had disabled) went out, the second one
//! (the first DATA reply) sent its first three bytes and then about 2 KB of
//! RAM that no descriptor named, and no done interrupt came again, so the
//! transmitter waited for it forever. The reference manual does not
//! describe a load on an enabled, done channel; the vendor's code never
//! does one.
//!
//! [`Dma::start`] therefore disables the channel, waits until it is neither
//! busy nor enabled (bounded: a channel that does not stop is refused, not
//! loaded), clears its done flags, writes the descriptor, and only then
//! loads it ([`ldma::LINKLOAD`]); [`Dma::stop`] disables it after each done
//! interrupt. [`Transmitter::watch`] and [`service`] (the LDMA error) abort a
//! transfer that never ends.

use super::{Channel, Transmitter};
use crate::{
    ldma::{
        self,
        CH_LINK,
        CH_SRC,
        CHBUSY,
        CHDIS,
        CHDONE,
        CHSTATUS,
        Descriptor,
        HOST_TX_CHANNEL,
        IF,
        IF_ERROR,
        LINKLOAD,
        REQDIS,
        Register,
        STATUS,
        STATUS_CHERROR_MASK,
        STATUS_CHERROR_SHIFT,
        channel,
    },
    usart::host::Ring,
};

/// The transmit channel's bit in the LDMA's per-channel registers.
pub(in crate::usart::host) const BIT: u32 = 1 << HOST_TX_CHANNEL;
/// Reads of `CHBUSY`/`CHSTATUS` before a channel that does not become idle
/// is given up on (each read is a few bus cycles; the channel finishes its
/// current unit, one byte, first).
const IDLE_POLLS: u32 = 1_000;

/// The LDMA as the transmit channel uses it: its registers, the descriptor
/// in RAM, and the bus addresses of the ring and of `TXDATA`.
pub(in crate::usart::host) trait Bus {
    /// Volatile read of `register`.
    fn read(&self, register: Register) -> u32;
    /// The bus address of the transmit ring's byte at index `index`.
    fn source(&self, index: usize) -> u32;
    /// Store the descriptor `words` where the channel loads it from, then a
    /// barrier (`DSB`): the descriptor and the queued bytes are in RAM before
    /// the channel reads them. Its bus address.
    ///
    /// # Safety
    ///
    /// The channel is idle: it does not read the descriptor while it is
    /// written.
    unsafe fn store(&mut self, words: Descriptor) -> u32;
    /// The bus address of the USART's `TXDATA`.
    fn txdata(&self) -> u32;
    /// Volatile write of `value` to `register`.
    ///
    /// # Safety
    ///
    /// As [`ldma::write`]: a write that starts a channel must leave it with
    /// a descriptor that only reads queued bytes of the ring.
    unsafe fn write(&mut self, register: Register, value: u32);
}

/// The transmit channel on `B`.
pub(in crate::usart::host) struct Dma<B>(B);

impl<B> Dma<B> {
    /// The LDMA as the transmit channel uses it.
    #[cfg(any(test, feature = "link-model"))]
    pub(in crate::usart::host) const fn bus(&self) -> &B { &self.0 }

    /// The LDMA as the transmit channel uses it.
    #[cfg(any(test, feature = "link-model"))]
    pub(in crate::usart::host) const fn bus_mut(&mut self) -> &mut B { &mut self.0 }

    /// The transmit channel on `bus`.
    pub(in crate::usart::host) const fn new(bus: B) -> Self { Self(bus) }
}

impl<B: Bus> Dma<B> {
    /// Disable the channel and wait until it is neither busy nor enabled:
    /// whether it became idle within [`IDLE_POLLS`] reads.
    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    fn idle(&mut self) -> bool {
        // SAFETY: disabling the channel starts no transfer.
        unsafe { self.0.write(CHDIS, BIT) }
        (0..IDLE_POLLS).any(|_| (self.0.read(CHBUSY) | self.0.read(CHSTATUS)) & BIT == 0)
    }
}

impl<B: Bus> Channel for Dma<B> {
    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    fn abort(&mut self, from: usize, count: usize) -> Option<usize> {
        if self.0.read(IF) & BIT != 0 {
            // It ended: the done interrupt releases its bytes.
            return None;
        }
        let idle = self.idle();
        let moved = self.0.read(channel(HOST_TX_CHANNEL, CH_SRC)).wrapping_sub(self.0.source(from));
        // SAFETY: clearing the done flags starts no transfer.
        unsafe { self.0.write(CHDONE.clear(), BIT) }
        // SAFETY: as above.
        unsafe { self.0.write(IF.clear(), BIT) }
        // A channel that did not stop, or a source outside the transfer:
        // the transfer's bytes are dropped (ASH retransmits its frames).
        Some(if idle { moved.saturating_cast::<usize>().min(count) } else { count })
    }

    fn hold(&mut self, held: bool) {
        let requests = if held { REQDIS.set() } else { REQDIS.clear() };
        // SAFETY: holding or releasing the transmit channel's requests moves
        // no byte the ring has not queued.
        unsafe { self.0.write(requests, BIT) }
    }

    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    fn start(&mut self, from: usize, count: usize) -> bool {
        if !self.idle() {
            return false;
        }
        // SAFETY: the channel is idle; clearing its flags starts nothing.
        unsafe { self.0.write(IF.clear(), BIT) }
        // SAFETY: as above.
        unsafe { self.0.write(CHDONE.clear(), BIT) }
        let words = ldma::m2p_bytes(self.0.source(from), self.0.txdata(), count);
        // SAFETY: the channel is idle, so it does not read the descriptor
        // while it is written.
        let link = unsafe { self.0.store(words) };
        // SAFETY: the channel is idle; `LINK` names the descriptor.
        unsafe { self.0.write(channel(HOST_TX_CHANNEL, CH_LINK), link) }
        // SAFETY: the descriptor only reads queued bytes of the transmit
        // ring into `TXDATA`; the ring's producer does not touch them until
        // `Transmitter::done` releases them.
        unsafe { self.0.write(LINKLOAD, BIT) }
        true
    }

    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    fn stop(&mut self) {
        self.idle();
        // SAFETY: clearing the done flag starts no transfer.
        unsafe { self.0.write(CHDONE.clear(), BIT) }
    }
}

/// The transmit channel's part of the `LDMA` interrupt at cycle stamp
/// `now`: reads and clears `IF` for the transmit channel, `IF.ERROR` and the
/// bits of `others` (the receive channel's), releases a finished transfer
/// and starts the next ([`Transmitter::done`]), and recovers from an error
/// ([`Transmitter::error`]). The flags of `others` that were set, for the
/// caller, and `IF.ERROR` when the error was another channel's (the
/// caller's to handle).
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
pub(in crate::usart::host) fn service<B, const N: usize>(
    dma: &mut Dma<B>,
    transmitter: &Transmitter,
    ring: &Ring<N>,
    now: u32,
    others: u32,
) -> u32
where
    B: Bus,
{
    let flags = dma.0.read(IF) & (BIT | IF_ERROR | others);
    if flags != 0 {
        // SAFETY: clearing the channels' flags starts no transfer.
        unsafe { dma.0.write(IF.clear(), flags) }
    }
    if flags & BIT != 0 {
        transmitter.done(ring, dma, now);
    }
    let mut theirs = flags & others;
    if flags & IF_ERROR != 0 {
        let channel_of_error = (dma.0.read(STATUS) >> STATUS_CHERROR_SHIFT) & STATUS_CHERROR_MASK;
        let ours = channel_of_error == HOST_TX_CHANNEL;
        transmitter.error(ring, dma, now, ours);
        if !ours {
            theirs |= IF_ERROR;
        }
    }
    theirs
}
