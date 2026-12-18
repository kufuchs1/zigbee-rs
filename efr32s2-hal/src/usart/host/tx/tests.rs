//! The transmitter against a model of its channel and the USART (`Wire`:
//! one byte leaves per `TXBL` request unless the channel's requests are
//! held, and a transfer that sent its last byte raises the done interrupt),
//! and the image's LDMA channel code ([`Dma`]) against the register model
//! of `model` ([`Link`], [`LdmaModel`]).

extern crate alloc;

use super::{
    Channel,
    STALL_MARGIN_US,
    Transmitter,
    XOFF,
    XOFF_LIMIT_US,
    XON,
    byte_cycles,
    chunk,
    dma::Dma,
    flow_request,
    model::{LdmaModel, PAINT},
    service_irq,
};
use crate::{
    delay::{CYCLES_PER_10_US, us_to_cycles},
    ldma::MAX_XFER,
    usart::host::{Ring, TX_RING, model::Link},
};
use alloc::{vec, vec::Vec};
use core::{iter, sync::atomic::Ordering};

/// A small ring, so the tests wrap it often.
const RING: usize = 64;
/// The dongle's line rate.
const BAUD: u32 = 921_600;
/// The RSTACK the NCP sends first after a reset.
const RSTACK: [u8; 6] = [0xC1, 0x02, 0x0B, 0x0A, 0x52, 0x7E];
/// The NCP's reply to bellows' `version(4)` as 025b670 queued it: DATA,
/// the randomised EZSP frame, CRC, flag.
const VERSION_REPLY: [u8; 12] = [0x01, 0x42, 0xA1, 0xA8, 0x47, 0x28, 0x15, 0xED, 0x92, 0x5B, 0x2C, 0x7E];

/// The LDMA channel and the USART behind it.
#[derive(Default)]
struct Wire {
    /// The channel's requests are held (`REQDIS`).
    held:    bool,
    /// The transfer loaded: ring index, bytes, bytes sent.
    loaded:  Option<(usize, usize, usize)>,
    /// Every byte on the wire.
    out:     Vec<u8>,
    /// Every transfer started: ring index and bytes.
    started: Vec<(usize, usize)>,
}

impl Channel for Wire {
    fn abort(&mut self, _from: usize, _count: usize) -> Option<usize> { self.loaded.take().map(|(_, _, sent)| sent) }

    fn hold(&mut self, held: bool) { self.held = held; }

    fn start(&mut self, from: usize, count: usize) -> bool {
        self.started.push((from, count));
        if count == 0 {
            // The interrupt transmitter: its `TXBL` interrupt unmasked.
            return true;
        }
        assert!(self.loaded.is_none(), "one transfer at a time");
        assert!((1..=MAX_XFER).contains(&count) && from.strict_add(count) <= RING, "a transfer stays inside the ring");
        self.loaded = Some((from, count, 0));
        true
    }

    fn stop(&mut self) {
        assert!(self.loaded.is_none(), "stopped after the last byte");
    }
}

impl Wire {
    /// `TXBL` requests for `bytes` bytes; the done interrupt ends a
    /// transfer and chains the next one.
    fn run(&mut self, bytes: usize, ring: &Ring<RING>, transmitter: &Transmitter) {
        for _ in 0..bytes {
            if self.held {
                return;
            }
            let Some((from, count, sent)) = self.loaded else { return };
            self.out.push(ring.peek(from.strict_add(sent)));
            let next = sent.strict_add(1);
            if next == count {
                self.loaded = None;
                transmitter.done(ring, self, 0);
            } else {
                self.loaded = Some((from, count, next));
            }
        }
    }
}

/// A writer as the ASH link is one: it keeps the unwritten rest of a frame
/// and offers it again (`Link::transmit`).
struct Writer {
    /// Frames not yet handed over whole.
    frames:  Vec<Vec<u8>>,
    /// Bytes of the first frame the link took.
    written: usize,
}

impl Writer {
    /// Offer the rest of the current frame, and the next frames once it went
    /// in whole; stop at the first partial write.
    fn write(&mut self, link: &mut Link) {
        while let Some(frame) = self.frames.first() {
            let rest = frame.get(self.written..).unwrap_or_default();
            let taken = link.try_write(rest);
            assert!(taken <= rest.len());
            self.written = self.written.strict_add(taken);
            if taken < rest.len() {
                return;
            }
            self.frames.remove(0);
            self.written = 0;
        }
    }
}

/// `count` bytes counting up from `first`.
fn bytes(first: u8, count: usize) -> Vec<u8> {
    (0..count).map(|offset| first.wrapping_add(offset.truncate())).collect()
}

#[test]
fn transfers_run_to_the_ring_s_end_and_wrap() {
    assert_eq!(chunk(0, 10, RING), 10);
    assert_eq!(chunk(54, 30, RING), 10, "up to the ring's end");
    assert_eq!(chunk(64, 30, RING), 30, "free-running indices");
    assert_eq!(chunk(0, 0, RING), 0);
    assert_eq!(chunk(0, 4096, 4096), MAX_XFER, "at most one descriptor's worth");
    // A frame across the ring's end: two transfers, the bytes in order.
    let (ring, transmitter, mut wire) = (Ring::<RING>::new(), Transmitter::new(), Wire::default());
    ring.head.store(54, Ordering::Relaxed);
    ring.tail.store(54, Ordering::Relaxed);
    let frame = bytes(0x40, 30);
    assert_eq!(ring.push_slice(&frame), 30);
    transmitter.kick_dma(&ring, &mut wire, 0);
    wire.run(100, &ring, &transmitter);
    assert_eq!(wire.started, [(54, 10), (0, 20)]);
    assert_eq!(wire.out, frame);
    assert!(ring.is_empty());
}

#[test]
fn an_xoff_holds_the_output_at_a_byte_boundary_until_xon() {
    let (ring, transmitter, mut wire) = (Ring::<RING>::new(), Transmitter::new(), Wire::default());
    let frame = bytes(1, 40);
    assert_eq!(ring.push_slice(&frame), 40);
    transmitter.kick_dma(&ring, &mut wire, 0);
    wire.run(17, &ring, &transmitter);
    // XOFF mid-frame: not one byte more leaves.
    transmitter.flow(true, 0, &mut wire);
    wire.run(100, &ring, &transmitter);
    assert_eq!(wire.out.len(), 17);
    // More output queued meanwhile waits too.
    assert_eq!(ring.push_slice(&bytes(0x80, 10)), 10);
    transmitter.kick_dma(&ring, &mut wire, 0);
    wire.run(100, &ring, &transmitter);
    assert_eq!(wire.out.len(), 17);
    // XON: the rest, in order, nothing lost or repeated.
    transmitter.flow(false, 0, &mut wire);
    wire.run(100, &ring, &transmitter);
    let mut expected = frame;
    expected.extend(bytes(0x80, 10));
    assert_eq!(wire.out, expected);
}

#[test]
fn a_full_ring_takes_only_what_fits_and_room_returns_as_bytes_leave() {
    let (ring, transmitter, mut wire) = (Ring::<RING>::new(), Transmitter::new(), Wire::default());
    assert_eq!(ring.push_slice(&bytes(0, 100)), RING, "full");
    assert_eq!(ring.push_slice(&[1, 2, 3]), 0);
    transmitter.kick_dma(&ring, &mut wire, 0);
    wire.run(10, &ring, &transmitter);
    // The bytes of the transfer in flight are released only at its end.
    assert_eq!(ring.push_slice(&[1, 2, 3]), 0, "the in-flight transfer still owns its bytes");
    wire.run(RING, &ring, &transmitter);
    assert_eq!(ring.push_slice(&[1, 2, 3]), 3);
    assert_eq!(wire.out, bytes(0, RING));
}

#[test]
fn the_host_s_last_flow_byte_decides() {
    assert_eq!(flow_request([0x7E, XOFF, 0x01].into_iter()), Some(true));
    assert_eq!(flow_request([XOFF, 0x55, XON].into_iter()), Some(false));
    assert_eq!(flow_request([XON, XOFF].into_iter()), Some(true));
    // ASH stuffs 0x11/0x13 out of frames (7D 31 / 7D 33): no flow request.
    assert_eq!(flow_request([0x7D, 0x31, 0x7D, 0x33, 0x7E].into_iter()), None);
    assert_eq!(flow_request(iter::empty()), None);
}

#[test]
fn an_xoff_expires_after_its_limit() {
    let (transmitter, mut wire) = (Transmitter::new(), Wire::default());
    let at = 0xFFFF_F000_u32;
    transmitter.flow(true, at, &mut wire);
    assert!(wire.held && transmitter.paused());
    let limit = us_to_cycles(XOFF_LIMIT_US);
    assert!(!transmitter.expire(at.wrapping_add(limit - 1), &mut wire), "not yet (across the counter's wrap)");
    assert!(wire.held);
    assert!(transmitter.expire(at.wrapping_add(limit), &mut wire));
    assert!(!wire.held && !transmitter.paused());
    // Without an XOFF nothing expires.
    assert!(!transmitter.expire(0, &mut wire));
    // Opening the link again forgets an XOFF.
    transmitter.flow(true, 0, &mut wire);
    transmitter.reset();
    assert!(!transmitter.paused());
}

#[test]
fn received_bytes_still_reach_the_reader() {
    // The scan only reads the receive ring: the reader gets every byte,
    // flow-control bytes included (the ASH decoder sees them too).
    let received = [0x1A, 0xC0, XOFF, 0x38, 0xBC, XON, 0x7E];
    let mut copy = Vec::new();
    let paused = flow_request(received.iter().copied().inspect(|&byte| copy.push(byte)));
    assert_eq!(paused, Some(false));
    assert_eq!(copy, received);
}

#[test]
fn the_interrupt_transmitter_honours_xoff_too() {
    let ring = Ring::<RING>::new();
    assert_eq!(ring.push_slice(&bytes(9, 5)), 5);
    let mut out = Vec::new();
    // Held: nothing written, the interrupt is masked.
    assert!(!service_irq(&ring, true, || true, |byte| out.push(byte)));
    assert_eq!(out, []);
    // Room for two: two bytes, the interrupt stays on.
    let mut room = 2_u32;
    let more =
        service_irq(&ring, false, || room.checked_sub(1).inspect(|&left| room = left).is_some(), |byte| out.push(byte));
    assert!(more);
    assert_eq!(out, bytes(9, 2));
    // Unlimited room: the rest, then the interrupt is masked.
    assert!(!service_irq(&ring, false, || true, |byte| out.push(byte)));
    assert_eq!(out, bytes(9, 5));
    // The interrupt transmitter is unmasked only for queued, released
    // output.
    let (transmitter, mut wire) = (Transmitter::new(), Wire::default());
    transmitter.kick_irq(&ring, &mut wire);
    assert!(wire.started.is_empty(), "nothing queued");
    assert_eq!(ring.push_slice(&[1]), 1);
    transmitter.flow(true, 0, &mut wire);
    transmitter.kick_irq(&ring, &mut wire);
    assert!(wire.started.is_empty(), "held");
    transmitter.flow(false, 0, &mut wire);
    transmitter.kick_irq(&ring, &mut wire);
    assert_eq!(wire.started, [(0, 0)]);
}

/// Characters on `link`'s line until it has been quiet for a while (at
/// most `limit`).
fn drain(link: &mut Link, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut quiet = 0_usize;
    for _ in 0..limit {
        if let Some(byte) = link.character() {
            out.push(byte);
            quiet = 0;
        } else {
            quiet = quiet.strict_add(1);
            if quiet > 64 {
                break;
            }
        }
    }
    out
}

#[test]
fn a_reply_after_the_rstack_goes_out_whole() {
    // The dongle on 025b670: RSTACK right, then `01 42 a1` and RAM. Every
    // transfer after the first loads a channel whose last one is done.
    for mut link in [Link::dma(BAUD), Link::interrupt(BAUD)] {
        assert_eq!(link.try_write(&RSTACK), RSTACK.len());
        assert_eq!(drain(&mut link, 100), RSTACK);
        assert!(link.tx_idle());
        assert_eq!(link.try_write(&VERSION_REPLY), VERSION_REPLY.len());
        let wire = drain(&mut link, 4_000);
        assert!(!wire.contains(&PAINT), "nothing but queued bytes leaves");
        assert_eq!(wire, VERSION_REPLY);
        assert!(link.tx_idle(), "the done interrupt released the reply");
        // And the next ones.
        for round in 0..5_u8 {
            let frame = bytes(round.strict_mul(16), 9);
            assert_eq!(link.try_write(&frame), 9);
            assert_eq!(drain(&mut link, 100), frame);
        }
        assert_eq!((link.bad_loads(), link.faults()), (0, 0));
    }
}

#[test]
fn every_load_finds_the_channel_disabled_and_its_done_flag_clear() {
    let (ring, transmitter, mut dma) = (Ring::<RING>::new(), Transmitter::new(), Dma::new(LdmaModel::default()));
    for round in 0..3_u8 {
        assert_eq!(ring.push_slice(&bytes(round, 7)), 7);
        transmitter.kick_dma(&ring, &mut dma, 0);
        assert!(dma.bus().enabled() && !dma.bus().done(), "loaded on an idle channel");
        for _ in 0..7_u32 {
            assert!(dma.bus_mut().request(&ring).is_some());
        }
        assert!(dma.bus().done() && dma.bus().enabled(), "a done channel stays enabled until CHDIS");
        transmitter.done(&ring, &mut dma, 0);
        assert!(!dma.bus().enabled() && !dma.bus().done(), "left idle after its done interrupt");
        assert!(ring.is_empty());
    }
    assert_eq!(dma.bus().bad(), 0);
}

#[test]
fn a_channel_that_does_not_stop_is_not_loaded() {
    let (ring, transmitter, mut dma) = (Ring::<RING>::new(), Transmitter::new(), Dma::new(LdmaModel::default()));
    dma.bus_mut().stick_busy(true);
    assert_eq!(ring.push_slice(&bytes(1, 5)), 5);
    transmitter.kick_dma(&ring, &mut dma, 0);
    assert!(!dma.bus().enabled(), "no LINKLOAD");
    assert_eq!(transmitter.faults(), 1);
    // The next write tries again.
    dma.bus_mut().stick_busy(false);
    transmitter.queued(&ring, &mut dma, 1);
    assert!(dma.bus().enabled());
    assert_eq!(dma.bus().bad(), 0);
}

#[test]
fn frames_of_any_size_go_out_in_order_across_the_ring_s_end() {
    for mut link in [Link::dma(BAUD), Link::interrupt(BAUD)] {
        let mut seed = 0x0BAD_F00D_u32;
        let mut rand = |modulus: u32| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 8_u32).rem_euclid(modulus).saturating_cast::<usize>()
        };
        let mut writer = Writer { frames: Vec::new(), written: 0 };
        let (mut expected, mut wire) = (Vec::new(), Vec::new());
        let mut next = 0_u8;
        for _ in 0..3_000_u32 {
            // Back-to-back frames of 1..=519 bytes (an encoded ASH frame is
            // at most 0x207), sometimes more than the ring holds at once.
            if writer.frames.len() < 6 {
                let frame = bytes(next, 1_usize.strict_add(rand(519)));
                next = next.wrapping_add(frame.len().truncate());
                expected.extend_from_slice(&frame);
                writer.frames.push(frame);
            }
            writer.write(&mut link);
            // Between writes the line sends 0..=300 characters.
            for _ in 0..rand(301) {
                wire.extend(link.character());
            }
        }
        // Bounded: a transmitter that stops must fail the test, not hang it.
        for _ in 0..expected.len() {
            if writer.frames.is_empty() && link.tx_idle() {
                break;
            }
            writer.write(&mut link);
            wire.extend(link.character());
        }
        assert!(expected.len() > 20 * TX_RING, "wrapped the ring many times");
        assert_eq!(wire.len(), expected.len());
        assert!(wire == expected, "every byte once, in order");
        assert_eq!((link.bad_loads(), link.faults()), (0, 0));
    }
}

#[test]
fn a_write_while_a_transfer_runs_waits_for_its_done_interrupt() {
    let mut link = Link::dma(BAUD);
    let (first, second) = (bytes(0x10, 20), bytes(0x60, 30));
    assert_eq!(link.try_write(&first), 20);
    let mut wire: Vec<u8> = (0..5_u32).filter_map(|_| link.character()).collect();
    // Queued behind the transfer in flight: no second load now.
    assert_eq!(link.try_write(&second), 30);
    assert_eq!(link.tx_pending(), 50);
    wire.extend(drain(&mut link, 200));
    let mut expected = first;
    expected.extend(second);
    assert_eq!(wire, expected);
    assert_eq!((link.bad_loads(), link.faults()), (0, 0));
}

#[test]
fn an_xoff_holds_both_transmitters_and_its_hold_is_no_stall() {
    for mut link in [Link::dma(BAUD), Link::interrupt(BAUD)] {
        let frame = bytes(0x20, 40);
        assert_eq!(link.try_write(&frame), 40);
        let mut wire: Vec<u8> = (0..10_u32).filter_map(|_| link.character()).collect();
        link.host_sent(&[0x7E, XOFF]);
        assert_eq!(drain(&mut link, 200), [], "held at a byte boundary");
        // Held for longer than a transfer's deadline: not aborted.
        link.wait_us(STALL_MARGIN_US.strict_mul(2));
        assert_eq!(link.try_write(&[]), 0);
        assert_eq!(drain(&mut link, 200), []);
        link.host_sent(&[XON]);
        wire.extend(drain(&mut link, 200));
        assert_eq!(wire, frame);
        assert_eq!((link.bad_loads(), link.faults()), (0, 0));
        // An XOFF without its XON is released after its limit, by a write.
        assert_eq!(link.try_write(&frame), 40);
        link.host_sent(&[XOFF]);
        link.wait_us(XOFF_LIMIT_US);
        assert_eq!(link.try_write(&[]), 0);
        assert_eq!(drain(&mut link, 200), frame);
    }
}

#[test]
fn a_transfer_that_never_ends_is_aborted_and_the_rest_sent() {
    // The dongle after its burst: the channel moved nothing more and raised
    // no done interrupt, and every later frame waited behind it.
    let mut link = Link::dma(BAUD);
    let frame = bytes(0x30, 24);
    assert_eq!(link.try_write(&frame), 24);
    let mut wire: Vec<u8> = (0..3_u32).filter_map(|_| link.character()).collect();
    link.stall_ldma();
    assert_eq!(drain(&mut link, 200), []);
    // Within its deadline nothing is aborted.
    link.wait_us(STALL_MARGIN_US.strict_sub(1_000));
    assert_eq!(link.try_write(&[]), 0);
    assert_eq!(link.faults(), 0);
    // Past it, the next write aborts it, keeps what it moved and sends the
    // rest.
    link.wait_us(2_000);
    let ack = bytes(0x90, 4);
    assert_eq!(link.try_write(&ack), 4);
    wire.extend(drain(&mut link, 200));
    let mut expected = frame;
    expected.extend(ack);
    assert_eq!(wire, expected);
    assert_eq!((link.bad_loads(), link.faults()), (0, 1));
    assert!(link.tx_idle());
}

#[test]
fn an_ldma_error_restarts_the_rest_of_the_transfer() {
    let mut link = Link::dma(BAUD);
    let frame = bytes(0x40, 16);
    assert_eq!(link.try_write(&frame), 16);
    let mut wire: Vec<u8> = (0..6_u32).filter_map(|_| link.character()).collect();
    link.raise_ldma_error();
    wire.extend(drain(&mut link, 200));
    assert_eq!(wire, frame);
    assert_eq!((link.bad_loads(), link.faults()), (0, 1));
}

#[test]
fn an_ldma_error_of_the_receive_channel_is_handed_on_and_the_transmitter_runs_on() {
    let mut link = Link::dma(BAUD);
    let frame = bytes(0x50, 16);
    assert_eq!(link.try_write(&frame), 16);
    let mut wire: Vec<u8> = (0..6_u32).filter_map(|_| link.character()).collect();
    assert!(link.raise_rx_ldma_error(), "the receive channel's error goes to the LDMA handler");
    wire.extend(drain(&mut link, 200));
    assert_eq!(wire, frame, "the transfer in flight is not the receiver's");
    // An error of the transmit channel stays the transmitter's own.
    assert_eq!(link.try_write(&frame), 16);
    let _first = link.character();
    link.raise_ldma_error();
    assert!(!Link::interrupt(BAUD).raise_rx_ldma_error(), "no LDMA transmitter");
}

#[test]
fn a_full_ring_takes_what_fits_and_the_writer_offers_the_rest_again() {
    for mut link in [Link::dma(BAUD), Link::interrupt(BAUD)] {
        let big = bytes(0, TX_RING.strict_add(700));
        let mut writer = Writer { frames: vec![big.clone()], written: 0 };
        writer.write(&mut link);
        assert_eq!(writer.written, TX_RING, "a partial write");
        assert_eq!(link.try_write(&[1]), 0, "full");
        let mut wire = Vec::new();
        for _ in 0..big.len().strict_mul(2) {
            if writer.frames.is_empty() && link.tx_idle() {
                break;
            }
            wire.extend(link.character());
            writer.write(&mut link);
        }
        assert_eq!(wire, big);
        assert_eq!((link.bad_loads(), link.faults()), (0, 0));
    }
}

#[test]
fn a_character_takes_ten_bit_times() {
    // 10 bits at `baud`, in time-base cycles (HCLK / 100 000 per 10 us).
    for baud in [115_200_u32, 460_800, 921_600] {
        let exact = u64::from(CYCLES_PER_10_US).strict_mul(1_000_000);
        assert_eq!(u64::from(byte_cycles(baud)), exact.div_ceil(u64::from(baud)));
    }
    assert!(byte_cycles(921_600) > 380 && byte_cycles(921_600) < 430);
}
