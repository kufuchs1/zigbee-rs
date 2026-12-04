//! The hand-off from an interrupt handler to the task that waits for it.
//!
//! A driver's future registers the task's waker in an [`IrqWaker`] first and
//! only then looks at the hardware state it waits for ([`until`]); the
//! handler changes that state first and only then wakes the slot. An event
//! that lands between the look and the task going to sleep therefore finds
//! the waker registered and wakes it: no wakeup is lost, and a wakeup that
//! finds the state unchanged only costs one more look.
//!
//! The slot is a critical section around an `Option<Waker>`: registering
//! clones the waker only when it changed (a few dozen cycles with
//! interrupts masked), waking takes it out and wakes it outside the
//! critical section.

use core::{
    cell::RefCell,
    future::{Future, poll_fn},
    task::{Poll, Waker},
};
use critical_section::Mutex;

/// One task's waker, woken from interrupt handlers.
pub struct IrqWaker {
    /// The waker the task registered last; taken by [`Self::wake`].
    slot: Mutex<RefCell<Option<Waker>>>,
}

impl IrqWaker {
    /// An empty slot.
    pub const fn new() -> Self { Self { slot: Mutex::new(RefCell::new(None)) } }

    /// Keep `waker` for the next [`Self::wake`] (a clone only when it differs
    /// from the one kept).
    pub fn register(&self, waker: &Waker) {
        critical_section::with(|cs| {
            let mut slot = self.slot.borrow_ref_mut(cs);
            if !slot.as_ref().is_some_and(|kept| kept.will_wake(waker)) {
                *slot = Some(waker.clone());
            }
        });
    }

    /// Wake the registered task, if any (it registers again when it polls).
    #[cfg_attr(
        not(any(test, feature = "isr-ack", all(feature = "rt", target_arch = "arm", target_os = "none"))),
        expect(dead_code, reason = "only interrupt handlers wake, and this build has none")
    )]
    pub fn wake(&self) {
        if let Some(waker) = critical_section::with(|cs| self.slot.borrow_ref_mut(cs).take()) {
            waker.wake();
        }
    }
}

/// Resolves with what `check` returns once it returns something. `check`
/// runs on every poll after the task's waker is registered in `waker`, so
/// an interrupt that changes what `check` looks at and then wakes `waker`
/// is never missed. Holds no resource between polls: dropping it is always
/// safe.
pub fn until<T, C>(waker: &IrqWaker, mut check: C) -> impl Future<Output = T>
where
    C: FnMut() -> Option<T>,
{
    poll_fn(move |cx| {
        waker.register(cx.waker());
        check().map_or(Poll::Pending, Poll::Ready)
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    extern crate std;

    use super::{IrqWaker, until};
    use alloc::{sync::Arc, task::Wake};
    use core::{
        future::Future as _,
        pin::pin,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
    };
    use std::thread;

    /// A waker that counts its wakes.
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) { self.wake_by_ref(); }

        fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::SeqCst); }
    }

    /// A counting waker and its count.
    fn counting() -> (Arc<Counter>, Waker) {
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        (Arc::clone(&counter), Waker::from(Arc::clone(&counter)))
    }

    #[test]
    fn a_wake_reaches_the_registered_waker_once() {
        let slot = IrqWaker::new();
        let (counter, waker) = counting();
        slot.wake();
        slot.register(&waker);
        slot.register(&waker);
        slot.wake();
        slot.wake();
        assert_eq!(counter.0.load(Ordering::SeqCst), 1, "one registration, one wake");
    }

    #[test]
    fn the_last_registered_waker_is_woken() {
        let slot = IrqWaker::new();
        let (first, first_waker) = counting();
        let (second, second_waker) = counting();
        slot.register(&first_waker);
        slot.register(&second_waker);
        slot.wake();
        assert_eq!((first.0.load(Ordering::SeqCst), second.0.load(Ordering::SeqCst)), (0, 1));
    }

    #[test]
    fn an_event_before_the_first_poll_completes_it_without_a_wake() {
        let slot = IrqWaker::new();
        let flag = AtomicBool::new(true);
        let (counter, waker) = counting();
        let mut future = pin!(until(&slot, || flag.load(Ordering::SeqCst).then_some(7_u8)));
        assert_eq!(future.as_mut().poll(&mut Context::from_waker(&waker)), Poll::Ready(7));
        assert_eq!(counter.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_event_after_the_check_wakes_the_task() {
        let slot = IrqWaker::new();
        let flag = AtomicBool::new(false);
        let (counter, waker) = counting();
        let mut future = pin!(until(&slot, || flag.load(Ordering::SeqCst).then_some(())));
        let mut cx = Context::from_waker(&waker);
        assert_eq!(future.as_mut().poll(&mut cx), Poll::Pending);
        // The "interrupt": state first, then the wake.
        flag.store(true, Ordering::SeqCst);
        slot.wake();
        assert_eq!(counter.0.load(Ordering::SeqCst), 1, "the pending task was woken");
        assert_eq!(future.as_mut().poll(&mut cx), Poll::Ready(()));
    }

    #[test]
    fn an_event_inside_the_check_is_not_lost() {
        // The interrupt fires after the waker is registered but before the
        // check reads the state: the check already sees it.
        let slot = IrqWaker::new();
        let flag = AtomicBool::new(false);
        let (counter, waker) = counting();
        let mut future = pin!(until(&slot, || {
            flag.store(true, Ordering::SeqCst);
            slot.wake();
            flag.load(Ordering::SeqCst).then_some(())
        }));
        assert_eq!(future.as_mut().poll(&mut Context::from_waker(&waker)), Poll::Ready(()));
        assert_eq!(counter.0.load(Ordering::SeqCst), 1, "the wake found the registered waker");
    }

    #[test]
    fn wakes_from_another_thread_are_never_lost() {
        // Many rounds of a racing "interrupt" thread: every round the task
        // either sees the event in its check or is woken after it.
        for _ in 0..200_u32 {
            let slot = Arc::new(IrqWaker::new());
            let flag = Arc::new(AtomicBool::new(false));
            let (counter, waker) = counting();
            let interrupt = {
                let (irq_slot, irq_flag) = (Arc::clone(&slot), Arc::clone(&flag));
                thread::spawn(move || {
                    irq_flag.store(true, Ordering::SeqCst);
                    irq_slot.wake();
                })
            };
            let mut future = pin!(until(&slot, || flag.load(Ordering::SeqCst).then_some(())));
            let first = future.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(interrupt.join().is_ok(), "the interrupt thread ran");
            if first.is_pending() {
                assert_eq!(counter.0.load(Ordering::SeqCst), 1, "a pending task is woken");
                assert_eq!(future.as_mut().poll(&mut Context::from_waker(&waker)), Poll::Ready(()));
            }
        }
    }
}
