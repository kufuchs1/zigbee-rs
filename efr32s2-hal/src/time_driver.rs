//! Embassy time driver on the RTCC (feature `time-driver`).
//!
//! Runs at 32,768 Hz from the LFRCO and keeps counting in EM2, so Embassy
//! timers stay valid across [`crate::power`] sleeps. A software queue
//! multiplexes timers onto RTCC CC0; the overflow interrupt extends the
//! counter to 64 bits. This module defines the time base's interrupt handler
//! (`SYSRTC_APP` on xG24; a die with an RTCC adds an `RTCC` handler that calls
//! `service`), which also clears the CC1 flag used by
//! [`crate::power::sleep_em2`].
//!
//! The application must select `embassy-time-driver/tick-hz-32_768` and
//! call [`init`] with the started [`Rtcc`] before using Embassy time.

#[cfg(ram_isr)]
use crate::waker::pend_deferred_wake;
use crate::{
    rtcc::{self, Channel, Rtcc},
    vectors::Interrupt,
};
#[cfg(ram_isr)]
use core::sync::atomic::{AtomicBool, Ordering};
use core::{cell::RefCell, task::Waker};
use cortex_m::{
    interrupt::{self, Mutex},
    peripheral::NVIC,
};
use embassy_time_driver::{Driver, TICK_HZ};
use embassy_time_queue_utils::Queue;

/// The time base's interrupt line: SYSRTC0's application interrupt on xG24.
#[cfg(feature = "efr32mg24")]
const TIME_IRQ: Interrupt = Interrupt::SYSRTC_APP;

const _: () =
    assert!(TICK_HZ == u64::from(rtcc::RTCC_HZ), "efr32s2-hal time-driver needs embassy-time-driver/tick-hz-32_768");

/// The time base's interrupt asked for the queue to be walked.
#[cfg(ram_isr)]
static REARM: AtomicBool = AtomicBool::new(false);

/// The Embassy driver: the timer queue, whose earliest deadline sits in CC0.
struct RtccDriver {
    /// The timers waiting, shared with the interrupt handler.
    queue: Mutex<RefCell<Queue>>,
}

impl RtccDriver {
    /// Arm CC0 for the earliest deadline in the queue, again until one is
    /// armed that has not passed yet.
    fn rearm(&self) {
        interrupt::free(|cs| {
            let mut queue = self.queue.borrow(cs).borrow_mut();
            let mut next = queue.next_expiration(rtcc::now64());
            while !Self::set_alarm(next) {
                next = queue.next_expiration(rtcc::now64());
            }
        });
    }

    /// Arm CC0 for `deadline`; `false` if it already passed.
    fn set_alarm(deadline: u64) -> bool {
        if deadline == u64::MAX {
            rtcc::disarm(Channel::Cc0);
            return true;
        }
        let Some(ticks) = rtcc::ticks_until(rtcc::now64(), deadline) else { return false };
        let _deadline = rtcc::arm(Channel::Cc0, ticks);
        true
    }
}

impl Driver for RtccDriver {
    fn now(&self) -> u64 { rtcc::now64() }

    fn schedule_wake(&self, at: u64, waker: &Waker) {
        let changed = interrupt::free(|cs| self.queue.borrow(cs).borrow_mut().schedule_wake(at, waker));
        if changed {
            self.rearm();
        }
    }
}

embassy_time_driver::time_driver_impl!(
    static DRIVER: RtccDriver = RtccDriver {
        queue: Mutex::new(RefCell::new(Queue::new())),
    }
);

/// Hand the running RTCC to Embassy and unmask its interrupt.
///
/// The handle only proves initialization: the driver uses the module-level
/// register functions from interrupt context.
#[inline]
pub fn init(_rtcc: Rtcc) {
    rtcc::enable_overflow_interrupt();
    NVIC::unpend(TIME_IRQ);
    // SAFETY: the handler of `TIME_IRQ` is this module's, and the driver's
    // state is behind a critical-section mutex, so unmasking cannot break a
    // critical section of the caller's.
    unsafe { NVIC::unmask(TIME_IRQ) }
}

/// The time base's interrupt: overflow epoch, Embassy CC0 alarm, CC1 sleep
/// wake.
#[cfg(not(ram_isr))]
fn service() {
    let flags = rtcc::take_flags();
    if flags.overflow {
        rtcc::note_overflow();
    }
    if flags.cc0 || flags.overflow {
        DRIVER.rearm();
    }
}

/// The time base's interrupt, in RAM: clears the flags and counts the
/// overflow epoch at once; the timer queue, which wakes tasks through
/// their wakers (code in flash), runs in the deferred wake
/// ([`service_deferred_wake`], `crate::waker`).
#[cfg(ram_isr)]
#[inline]
#[unsafe(link_section = ".ram_isr")]
fn service() {
    let flags = rtcc::take_flags();
    if flags.overflow {
        rtcc::note_overflow();
    }
    if flags.cc0 || flags.overflow {
        REARM.store(true, Ordering::Release);
        pend_deferred_wake();
    }
}

/// The deferred part of the time base's interrupt (the `SW0` handler): wake
/// the timers that expired and arm CC0 for the next one.
#[cfg(ram_isr)]
pub(crate) fn service_deferred_wake() {
    if REARM.swap(false, Ordering::AcqRel) {
        DRIVER.rearm();
    }
}

/// SYSRTC0 application interrupt (xG24).
#[cfg(feature = "efr32mg24")]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
#[unsafe(no_mangle)]
extern "C" fn SYSRTC_APP() { service(); }
