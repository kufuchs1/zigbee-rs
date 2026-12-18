//! Models of the transmit channels for [`super::super::model::Link`]
//! and the transmitter's tests: LDMA channel 1's registers and the
//! descriptor in RAM ([`LdmaModel`], under the image's [`super::dma::Dma`]),
//! and the `TXBL` interrupt's enable ([`IrqModel`]).
//!
//! The LDMA model holds what the vendor's drivers rely on and the
//! transmitter depends on: a load (`LINKLOAD`) reads the descriptor at the
//! channel's `LINK` and enables the channel; each `TXBL` request moves one
//! byte from `SRC` (which advances) into the USART; when the last one moved
//! the channel sets its `CHDONE` bit and, with `DONEIEN`, its `IF` bit, and
//! stays enabled until `CHDIS`. A load on a channel that is still enabled or
//! whose `CHDONE` is set is what the vendor's drivers never do; the model
//! answers it as the SONOFF Dongle-PMG24 did (pmg24 025b670, zigbee-rs
//! a5d254ed): the transfer's first three bytes, then [`PAINT`] (the stack
//! paint that dominated the RAM it sent) for one maximum transfer, and no
//! done flag. It counts such loads and every write the transmitter is not
//! expected to make ([`LdmaModel::bad`]).

use super::{
    Channel,
    dma::{BIT, Bus},
};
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
        MAX_XFER,
        REQDIS,
        Register,
        STATUS,
        STATUS_CHERROR_SHIFT,
        channel,
    },
    usart::host::Ring,
};

/// The bus address the model gives the ring's index 0.
const RING_BASE: u32 = 0x2000_8000;
/// The bus address of the descriptor in the model's RAM.
const DESCRIPTOR_BASE: u32 = 0x2000_7F00;
/// USART0 `TXDATA` on the xG24.
const TXDATA: u32 = 0x4005_C03C;
/// Bytes of the transfer that a load on an enabled or done channel sent
/// before the RAM (the dongle: `01 42 a1`, what the USART's buffer and shift
/// register take at once).
const RIGHT_BEFORE_RAM: usize = 3;
/// The byte such a transfer continues with: the image's stack paint.
pub(super) const PAINT: u8 = 0xCC;
/// `CTRL.DONEIEN`.
const DONEIEN: u32 = 1 << 20;

/// A test's fault of the channel.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Knob {
    /// The channel moves nothing more and raises nothing until it is
    /// disabled.
    Stalled,
    /// `CHBUSY` stays set whatever the channel does.
    #[cfg(test)]
    StuckBusy,
}

/// LDMA channel [`HOST_TX_CHANNEL`] and the descriptor in RAM. The
/// per-channel registers hold the transmit channel's bit ([`BIT`]).
#[derive(Default)]
pub(in crate::usart::host) struct LdmaModel {
    /// Loads on a channel still enabled or done, and writes the transmitter
    /// should not make.
    bad:       usize,
    /// `CHDONE`.
    chdone:    u32,
    /// `CHSTATUS`: the channel is enabled.
    chen:      u32,
    /// `CTRL` of the loaded descriptor.
    control:   u32,
    /// Bytes left before a bad load's transfer leaves the ring (`Some`: the
    /// transfer is a bad load's).
    corrupt:   Option<usize>,
    /// `IF`: the transmit channel's bit and `ERROR`.
    flags:     u32,
    /// The test's fault of the channel.
    knob:      Option<Knob>,
    /// `CH[1].LINK`.
    link:      u32,
    /// The descriptor in RAM.
    memory:    Descriptor,
    /// Units left in the loaded transfer.
    remaining: usize,
    /// `REQDIS`: the channel's requests are held.
    reqdis:    u32,
    /// `CH[1].SRC`.
    source:    u32,
    /// `STATUS.CHERROR` of the last error.
    status:    u32,
}

impl LdmaModel {
    /// Loads on an enabled or done channel and unexpected writes.
    pub(in crate::usart::host) const fn bad(&self) -> usize { self.bad }

    /// `CHDONE`.
    #[cfg(test)]
    pub(super) const fn done(&self) -> bool { self.chdone & BIT != 0 }

    /// `CHSTATUS`.
    #[cfg(test)]
    pub(super) const fn enabled(&self) -> bool { self.chen & BIT != 0 }

    /// The channel stopped with an error (an `IF.ERROR` the test raises).
    pub(in crate::usart::host) const fn fail(&mut self) {
        self.flags |= IF_ERROR;
        self.status = HOST_TX_CHANNEL << STATUS_CHERROR_SHIFT;
        self.chen = 0;
    }

    /// Another channel (`channel`) stopped with an error: `IF.ERROR` with
    /// `STATUS.CHERROR` naming it; the transmit channel runs on.
    pub(in crate::usart::host) const fn fail_other(&mut self, channel: u32) {
        self.flags |= IF_ERROR;
        self.status = channel << STATUS_CHERROR_SHIFT;
    }

    /// An interrupt flag is set (`IF`).
    pub(in crate::usart::host) const fn interrupting(&self) -> bool { self.flags != 0 }

    /// `LINKLOAD`: load the descriptor at `LINK` and enable the channel.
    fn load(&mut self) {
        if (self.chen | self.chdone) & BIT != 0 {
            self.bad = self.bad.strict_add(1);
            self.corrupt = Some(RIGHT_BEFORE_RAM);
        } else {
            self.corrupt = None;
        }
        let [control, source, destination, link] = self.memory;
        let count = ((control >> 4_u32) & 0x7FF).strict_add(1).saturating_cast::<usize>();
        // Only the image's single M2P byte descriptor into `TXDATA`.
        if self.link & !3 != DESCRIPTOR_BASE || ldma::m2p_bytes(source, TXDATA, count).iter().ne(self.memory.iter()) {
            self.bad = self.bad.strict_add(1);
        }
        self.control = control;
        self.source = source;
        self.remaining = if self.corrupt.is_some() { MAX_XFER } else { count };
        self.chen = if destination == TXDATA && link == 0 { BIT } else { 0 };
    }

    /// One `TXBL` request: the byte the channel moves into the USART.
    pub(in crate::usart::host) fn request<const N: usize>(&mut self, ring: &Ring<N>) -> Option<u8> {
        if self.chen & BIT == 0 || self.reqdis & BIT != 0 || self.knob == Some(Knob::Stalled) || self.remaining == 0 {
            return None;
        }
        let index = self.source.wrapping_sub(RING_BASE).saturating_cast::<usize>();
        let byte = match self.corrupt {
            Some(0) => PAINT,
            Some(left) => {
                self.corrupt = Some(left.strict_sub(1));
                ring.peek(index)
            },
            None => {
                if index >= N {
                    self.bad = self.bad.strict_add(1);
                }
                ring.peek(index)
            },
        };
        self.source = self.source.wrapping_add(1);
        self.remaining = self.remaining.strict_sub(1);
        if self.remaining == 0 && self.corrupt.is_none() {
            self.chdone |= BIT;
            if self.control & DONEIEN != 0 {
                self.flags |= BIT;
            }
        }
        Some(byte)
    }

    /// The channel stops moving and raises nothing until it is disabled.
    pub(in crate::usart::host) const fn stall(&mut self) { self.knob = Some(Knob::Stalled); }

    /// Keep `CHBUSY` set whatever the channel does (`false`: as it is).
    #[cfg(test)]
    pub(super) const fn stick_busy(&mut self, stuck: bool) {
        self.knob = if stuck { Some(Knob::StuckBusy) } else { None };
    }
}

impl Bus for LdmaModel {
    fn read(&self, register: Register) -> u32 {
        match register {
            CHSTATUS => self.chen,
            CHBUSY => match self.knob {
                #[cfg(test)]
                Some(Knob::StuckBusy) => BIT,
                Some(Knob::Stalled) => 0,
                None => self.chen & !self.reqdis & if self.remaining == 0 { 0 } else { BIT },
            },
            CHDONE => self.chdone,
            IF => self.flags,
            STATUS => self.status,
            other if other == channel(HOST_TX_CHANNEL, CH_SRC) => self.source,
            _ => 0,
        }
    }

    fn source(&self, index: usize) -> u32 { RING_BASE.strict_add(index.saturating_cast()) }

    unsafe fn store(&mut self, words: Descriptor) -> u32 {
        if self.chen & BIT != 0 && self.remaining != 0 {
            // Rewritten under a running channel.
            self.bad = self.bad.strict_add(1);
        }
        self.memory = words;
        DESCRIPTOR_BASE
    }

    fn txdata(&self) -> u32 { TXDATA }

    unsafe fn write(&mut self, register: Register, value: u32) {
        let ours = value & BIT != 0;
        match register {
            CHDIS if ours => {
                self.chen = 0;
                self.remaining = 0;
                self.corrupt = None;
                if self.knob == Some(Knob::Stalled) {
                    self.knob = None;
                }
            },
            LINKLOAD if ours => self.load(),
            other if other == CHDONE.clear() && ours => self.chdone = 0,
            other if other == IF.clear() => self.flags &= !value,
            other if other == REQDIS.set() && ours => self.reqdis = BIT,
            other if other == REQDIS.clear() && ours => self.reqdis = 0,
            other if other == channel(HOST_TX_CHANNEL, CH_LINK) => self.link = value,
            _ => self.bad = self.bad.strict_add(1),
        }
    }
}

/// The `TXBL` interrupt transmitter's enable (`IEN.TXBL`).
#[derive(Default)]
pub(in crate::usart::host) struct IrqModel {
    /// `IEN.TXBL`.
    enabled: bool,
}

impl IrqModel {
    /// `IEN.TXBL` is set.
    pub(in crate::usart::host) const fn enabled(&self) -> bool { self.enabled }
}

impl Channel for IrqModel {
    fn abort(&mut self, _from: usize, _count: usize) -> Option<usize> { None }

    fn hold(&mut self, held: bool) { self.enabled = !held; }

    fn start(&mut self, _from: usize, _count: usize) -> bool {
        self.enabled = true;
        true
    }

    fn stop(&mut self) { self.enabled = false; }
}
