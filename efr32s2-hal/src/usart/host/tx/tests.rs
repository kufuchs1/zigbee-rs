//! The transmitter against a model of its LDMA channel and the USART: one
//! byte leaves per `TXBL` request unless the channel's requests are held,
//! and a transfer that sent its last byte raises the done interrupt.

extern crate alloc;

use super::{Channel, Transmitter, XOFF, XOFF_LIMIT_US, XON, chunk, flow_request, service_irq};
use crate::{delay::us_to_cycles, ldma::MAX_XFER, usart::host::Ring};
use alloc::vec::Vec;
use core::{iter, sync::atomic::Ordering};

/// A small ring, so the tests wrap it often.
const RING: usize = 64;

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
    fn hold(&mut self, held: bool) { self.held = held; }

    fn start(&mut self, from: usize, count: usize) {
        self.started.push((from, count));
        if count == 0 {
            // The interrupt transmitter: its `TXBL` interrupt unmasked.
            return;
        }
        assert!(self.loaded.is_none(), "one transfer at a time");
        assert!((1..=MAX_XFER).contains(&count) && from.strict_add(count) <= RING, "a transfer stays inside the ring");
        self.loaded = Some((from, count, 0));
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
                transmitter.done(ring, self);
            } else {
                self.loaded = Some((from, count, next));
            }
        }
    }
}

impl<const M: usize> Ring<M> {
    /// The byte at ring index `index`, as the DMA reads it.
    fn peek(&self, index: usize) -> u8 {
        // SAFETY: the test is the only thread; the byte was queued.
        self.buf.get(index).map_or(0, |slot| unsafe { slot.get().read() })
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
    transmitter.kick_dma(&ring, &mut wire);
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
    transmitter.kick_dma(&ring, &mut wire);
    wire.run(17, &ring, &transmitter);
    // XOFF mid-frame: not one byte more leaves.
    transmitter.flow(true, 0, &mut wire);
    wire.run(100, &ring, &transmitter);
    assert_eq!(wire.out.len(), 17);
    // More output queued meanwhile waits too.
    assert_eq!(ring.push_slice(&bytes(0x80, 10)), 10);
    transmitter.kick_dma(&ring, &mut wire);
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
    transmitter.kick_dma(&ring, &mut wire);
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
