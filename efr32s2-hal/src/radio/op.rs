//! How a radio future waits, and the guard of an asynchronous operation.
//!
//! # The wake sources
//!
//! [`wake`] wakes the task that waits on the radio. It is called by
//!
//! * the `RAC_RSM` handler, after servicing the sequencer, on every state
//!   change of the radio state machine: the end of a transmission (`TX` to the
//!   held `TXPD`, or `TX` to `OFF` when it aborted), the start and the end of a
//!   received frame (`RXSEARCH` to `RXFRAME` and back);
//! * with `isr-ack`, the queue of the `FRC` interrupt whenever it queued a
//!   frame for the task (`isr_ack::RxQueue::push`), so a frame that was
//!   acknowledged in the interrupt reaches the task without polling.
//!
//! The futures register the task's waker first and only then read the
//! hardware flags they wait for ([`crate::waker::until`]); the handlers
//! change the radio's state first and wake second. A state change between
//! the read and the task's sleep therefore wakes the task again: no
//! wakeup is lost.
//!
//! Every wait has an `embassy-time` deadline, and the flags are read once
//! more when it passes, so an event whose flag became visible just after
//! its wake is still seen (at the deadline, never lost). Without the `rt`
//! feature nothing runs the handlers: the futures then wake themselves on
//! every poll (the executor polls them in a loop, as `yield_now` did).
//!
//! # Cancellation
//!
//! A radio future may be dropped at any `.await` (the MAC's receive window
//! inside a `select`, a timed-out scan). [`Op`] keeps that safe:
//!
//! * with `isr-ack` it holds the operation lock from the start of the operation
//!   to its end, as the synchronous operations do, and releases it on drop, so
//!   a dropped future never leaves the `FRC` line masked;
//! * a transmission dropped between its start and its end (`Radio::tx_open`) is
//!   stopped on drop: the PA is ramped down, the transmitter disabled and the
//!   RSM brought to `OFF` (bounded, as at the end of every transmission), and
//!   the attempt counts as a failed one. The receiver is then off; the next
//!   operation that needs it turns it on.
//!
//! Waits outside a transmission (the ACK wait, a CSMA-CA backoff, the
//! samples of an energy detection, a receive window) hold no state that
//! outlives them: the receiver stays as they left it.

use super::{Radio, service_sequencer};
use crate::waker::{IrqWaker, until};
use core::future::Future;
#[cfg(all(test, feature = "isr-ack"))]
use core::task::Waker;
#[cfg(not(feature = "rt"))]
use core::{future::poll_fn, pin::pin};
use embassy_futures::select::{Either, select};
use embassy_time::{Instant, Timer};

/// The task that waits on the radio.
static RADIO: IrqWaker = IrqWaker::new();

/// An asynchronous radio operation in progress: the operation lock (with
/// `isr-ack`) and the transmission it may leave open, both released on
/// drop.
pub(super) struct Op<'radio> {
    /// The radio the operation runs on.
    radio: &'radio mut Radio,
}

impl<'radio> Op<'radio> {
    /// Start an operation on `radio` (take the operation lock).
    #[cfg_attr(
        not(feature = "isr-ack"),
        expect(clippy::missing_const_for_fn, reason = "const only without `isr-ack`, whose lock is not const")
    )]
    pub(super) fn begin(radio: &'radio mut Radio) -> Self {
        #[cfg(feature = "isr-ack")]
        super::isr_ack::lock(radio);
        Self { radio }
    }

    /// The radio the operation runs on.
    pub(super) const fn radio(&mut self) -> &mut Radio { self.radio }
}

impl Drop for Op<'_> {
    fn drop(&mut self) {
        if self.radio.tx_open {
            // The future was dropped mid-transmission.
            self.radio.finish_tx(false);
        }
        #[cfg(feature = "isr-ack")]
        super::isr_ack::unlock(self.radio);
    }
}

/// `future`, woken on every poll when no `RAC_RSM` handler wakes it.
#[cfg(feature = "rt")]
const fn self_waking<F>(future: F) -> F
where
    F: Future,
{
    future
}

/// `future`, woken on every poll when no `RAC_RSM` handler wakes it.
#[cfg(not(feature = "rt"))]
async fn self_waking<F>(future: F) -> F::Output
where
    F: Future,
{
    let mut pinned = pin!(future);
    poll_fn(|cx| {
        let poll = pinned.as_mut().poll(cx);
        if poll.is_pending() {
            cx.waker().wake_by_ref();
        }
        poll
    })
    .await
}

/// Resolves with what `check` returns once it returns something, or with
/// what it returns once more at `deadline`. `check` runs after the task's
/// waker is registered; the sequencer is serviced before each run (the
/// `RAC_RSM` handler's work, for builds without `rt`).
///
/// Cancel-safe: holds nothing between polls.
pub(super) async fn wait<T>(deadline: Instant, mut check: impl FnMut() -> Option<T>) -> Option<T> {
    let event = until(&RADIO, || {
        service_sequencer();
        check()
    });
    match select(self_waking(event), Timer::at(deadline)).await {
        Either::First(found) => Some(found),
        Either::Second(()) => {
            service_sequencer();
            check()
        },
    }
}

/// Wake the task that waits on the radio (interrupt handlers, after they
/// changed the radio's state).
#[cfg(any(feature = "isr-ack", all(feature = "rt", target_arch = "arm", target_os = "none")))]
#[inline]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
pub(super) fn wake() { RADIO.wake(); }

/// The deferred wake of the task that waits on the radio
/// (`crate::waker`, handlers in RAM).
#[cfg(ram_isr)]
pub(super) fn service_deferred_wake() { RADIO.service(); }

/// Register `waker` as the task that waits on the radio (host tests of
/// the hand-offs).
#[cfg(all(test, feature = "isr-ack"))]
pub(super) fn register(waker: &Waker) { RADIO.register(waker); }
