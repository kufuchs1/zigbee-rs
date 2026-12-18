//! The host link's transmitter off the target (feature `link-model`), for
//! the host tests of a product's writer, such as an NCP's ASH link.
//!
//! [`Link`] runs the image's code from [`super::Uart::try_write`] to the
//! channel: the ring, the transmitter (`tx`) and LDMA channel 1's
//! code (`tx::dma`) over a model of its registers that answers a load the
//! way the vendor's drivers never make it as the SONOFF Dongle-PMG24 did
//! (`tx::model`), or the `TXBL` interrupt transmitter (`uart-tx-irq`).

use super::{
    Ring,
    TX_RING,
    tx::{
        Channel as _,
        Transmitter,
        dma::{Dma, service},
        flow_request,
        model::{IrqModel, LdmaModel},
        service_irq,
    },
};
use crate::{
    delay::us_to_cycles,
    ldma::{HOST_RX_CHANNEL, IF_ERROR},
};
use core::mem;

/// The host link's transmitter off the target, for a product's host tests.
///
/// [`super::Uart::try_write`]'s code from the ring to the channel, with
/// LDMA channel 1's registers modelled (or the `TXBL` interrupt), and the
/// host's line as one byte per character time.
pub struct Link {
    /// LDMA channel 1 over the register model (`None`: the `TXBL`
    /// interrupt drives the output).
    dma:         Option<Dma<LdmaModel>>,
    /// The `TXBL` interrupt's enable (unused with [`Self::dma`]).
    irq:         IrqModel,
    /// Cycle stamps of the time base.
    now:         u32,
    /// The transmit ring.
    ring:        Ring<TX_RING>,
    /// The transmitter.
    transmitter: Transmitter,
}

impl Link {
    /// Loads on an enabled or done channel and other writes the vendor's
    /// drivers never make (0 for a correct transmitter); 0 for the
    /// interrupt transmitter.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn bad_loads(&self) -> usize { self.dma.as_ref().map_or(0, |dma| dma.bus().bad()) }

    /// One character time on the line: the channel moves at most one byte
    /// into the USART, which sends it (returned), then a pending LDMA
    /// interrupt runs.
    #[inline]
    pub fn character(&mut self) -> Option<u8> {
        self.now = self.now.wrapping_add(self.transmitter.byte_cycles());
        if let Some(dma) = self.dma.as_mut() {
            let byte = dma.bus_mut().request(&self.ring);
            if dma.bus().interrupting() {
                service(dma, &self.transmitter, &self.ring, self.now, 0);
            }
            return byte;
        }
        let mut sent = None;
        if self.irq.enabled() {
            let mut room = true;
            let keep = service_irq(
                &self.ring,
                self.transmitter.paused(),
                || mem::replace(&mut room, false),
                |byte| sent = Some(byte),
            );
            if !keep {
                self.irq.stop();
            }
        }
        sent
    }

    /// The link at `baud` on LDMA channel 1 (the default transmitter).
    #[inline]
    #[must_use = "the model is only built"]
    pub fn dma(baud: u32) -> Self { Self::new(baud, Some(Dma::new(LdmaModel::default()))) }

    /// Transfers the transmitter gave up on (wrapping).
    #[inline]
    #[must_use = "the count is only read"]
    pub fn faults(&self) -> u32 { self.transmitter.faults() }

    /// The host sent `bytes`: the receiver's interrupt scans them for XON
    /// and XOFF.
    #[inline]
    pub fn host_sent(&mut self, bytes: &[u8]) {
        if let Some(paused) = flow_request(bytes.iter().copied()) {
            match self.dma.as_mut() {
                Some(dma) => self.transmitter.flow(paused, self.now, dma),
                None => self.transmitter.flow(paused, self.now, &mut self.irq),
            }
        }
    }

    /// The link at `baud` on the `TXBL` interrupt (feature `uart-tx-irq`).
    #[inline]
    #[must_use = "the model is only built"]
    pub fn interrupt(baud: u32) -> Self { Self::new(baud, None) }

    /// The link at `baud` on `dma`, or on the `TXBL` interrupt.
    fn new(baud: u32, dma: Option<Dma<LdmaModel>>) -> Self {
        let transmitter = Transmitter::new();
        transmitter.set_rate(baud);
        Self { dma, irq: IrqModel::default(), now: 0, ring: Ring::new(), transmitter }
    }

    /// The LDMA stops the transmit channel with an error (`IF.ERROR`); its
    /// interrupt runs. Nothing for the interrupt transmitter.
    #[inline]
    pub fn raise_ldma_error(&mut self) {
        if let Some(dma) = self.dma.as_mut() {
            dma.bus_mut().fail();
            service(dma, &self.transmitter, &self.ring, self.now, 0);
        }
    }

    /// The LDMA stops the receive channel with an error (`IF.ERROR`,
    /// `STATUS.CHERROR` naming it); its interrupt runs. Whether the
    /// transmitter's part of the interrupt hands the error on (the `LDMA`
    /// handler latches it for `Uart::rx_dma_failed`); the transmit channel
    /// runs on. Nothing for the interrupt transmitter.
    #[inline]
    pub fn raise_rx_ldma_error(&mut self) -> bool {
        self.dma.as_mut().is_some_and(|dma| {
            dma.bus_mut().fail_other(HOST_RX_CHANNEL);
            service(dma, &self.transmitter, &self.ring, self.now, 0) & IF_ERROR != 0
        })
    }

    /// The LDMA channel stops moving bytes and raises nothing until it is
    /// disabled, as the dongle's did after its burst.
    #[inline]
    pub const fn stall_ldma(&mut self) {
        if let Some(dma) = self.dma.as_mut() {
            dma.bus_mut().stall();
        }
    }

    /// Queue as much of `data` as fits, as [`super::Uart::try_write`] does;
    /// 0 when the ring is full.
    #[inline]
    pub fn try_write(&mut self, data: &[u8]) -> usize {
        let count = self.ring.push_slice(data);
        if let Some(dma) = self.dma.as_mut() {
            self.transmitter.queued(&self.ring, dma, self.now);
        } else {
            self.transmitter.expire(self.now, &mut self.irq);
            self.transmitter.kick_irq(&self.ring, &mut self.irq);
        }
        count
    }

    /// Nothing queued (the model's USART sends a byte within its character
    /// time).
    #[inline]
    #[must_use = "the state is only read"]
    pub fn tx_idle(&self) -> bool { self.ring.is_empty() }

    /// Bytes queued, those of the transfer in flight included.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn tx_pending(&self) -> usize { self.ring.len() }

    /// `us` microseconds pass with nothing on the line.
    #[inline]
    pub const fn wait_us(&mut self, us: u32) { self.now = self.now.wrapping_add(us_to_cycles(us)); }
}
