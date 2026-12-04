//! Zero-storage static observer hooks for platform-specific metrics.

use crate::RouterAppError;
use zigbee_mac::MacDriver;
use zigbee_runtime::{
    ZigbeeDevice,
    event_loop::{StackEvent, StartError, TickResult},
    role::DeviceRole,
};

/// Static metrics observer.
///
/// Implementations normally forward these associated functions to a
/// fixed-address or `static` metrics block. No observer value is stored in the
/// application, so selecting [`NoObserver`] costs no RAM and a Telink product
/// can retain debugger-stable global metrics.
///
/// Hooks run in the application future and must remain bounded and
/// nonblocking. They receive only immutable stack access and must not perform
/// protocol traffic or per-frame logging that perturbs MAC timing.
pub trait RouterObserver<M, R>
where
    M: MacDriver,
    R: DeviceRole,
{
    /// Called immediately before the bounded receive primitive.
    #[inline]
    fn on_before_receive(_device: &ZigbeeDevice<M, R>, _timeout_us: u32) {}

    /// Called when a fresh commissioning attempt starts, with its number and
    /// start time in microseconds.
    #[inline]
    fn on_commissioning_attempt(_device: &ZigbeeDevice<M, R>, _attempt: u32, _started_us: u32) {}

    /// Called when the lifecycle reports an unrecoverable error.
    #[inline]
    fn on_fault(_device: &ZigbeeDevice<M, R>, _error: RouterAppError) {}

    /// Called after one incoming frame has been processed by the runtime.
    #[inline]
    fn on_frame_processed(_device: &ZigbeeDevice<M, R>, _event: Option<&StackEvent>, _elapsed_us: u32) {}

    /// Called as soon as the MAC returns one normal data indication.
    #[inline]
    fn on_frame_received(_device: &ZigbeeDevice<M, R>, _receive_elapsed_us: u32) {}

    /// Called only after security is checkpointed and any child table is live.
    #[inline]
    fn on_network_ready(_device: &ZigbeeDevice<M, R>) {}

    /// Called when a secured rejoin starts, with its start time in
    /// microseconds.
    #[inline]
    fn on_secure_rejoin_attempt(_device: &ZigbeeDevice<M, R>, _started_us: u32) {}

    /// Called with the outcome of a secured rejoin.
    #[inline]
    fn on_secure_rejoin_result(_device: &ZigbeeDevice<M, R>, _result: Result<u16, StartError>) {}

    /// Called with every stack event the lifecycle handles.
    #[inline]
    fn on_stack_event(_device: &ZigbeeDevice<M, R>, _event: &StackEvent) {}

    /// Called with the outcome of a commissioning attempt.
    #[inline]
    fn on_start_result(_device: &ZigbeeDevice<M, R>, _result: Result<u16, StartError>) {}

    /// Called after each runtime tick with its result.
    #[inline]
    fn on_tick(_device: &ZigbeeDevice<M, R>, _elapsed_secs: u16, _result: &TickResult) {}

    /// Called after a committed factory reset has either completed its
    /// journal and child-table work or failed.
    #[inline]
    fn on_urgent_factory_reset_result(_device: &ZigbeeDevice<M, R>, _result: Result<(), RouterAppError>) {}
}

/// No observer: every hook is empty.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct NoObserver;

impl<M, R> RouterObserver<M, R> for NoObserver
where
    M: MacDriver,
    R: DeviceRole,
{
    #[inline]
    fn on_before_receive(_device: &ZigbeeDevice<M, R>, _timeout_us: u32) {}

    #[inline]
    fn on_commissioning_attempt(_device: &ZigbeeDevice<M, R>, _attempt: u32, _started_us: u32) {}

    #[inline]
    fn on_fault(_device: &ZigbeeDevice<M, R>, _error: RouterAppError) {}

    #[inline]
    fn on_frame_processed(_device: &ZigbeeDevice<M, R>, _event: Option<&StackEvent>, _elapsed_us: u32) {}

    #[inline]
    fn on_frame_received(_device: &ZigbeeDevice<M, R>, _receive_elapsed_us: u32) {}

    #[inline]
    fn on_network_ready(_device: &ZigbeeDevice<M, R>) {}

    #[inline]
    fn on_secure_rejoin_attempt(_device: &ZigbeeDevice<M, R>, _started_us: u32) {}

    #[inline]
    fn on_secure_rejoin_result(_device: &ZigbeeDevice<M, R>, _result: Result<u16, StartError>) {}

    #[inline]
    fn on_stack_event(_device: &ZigbeeDevice<M, R>, _event: &StackEvent) {}

    #[inline]
    fn on_start_result(_device: &ZigbeeDevice<M, R>, _result: Result<u16, StartError>) {}

    #[inline]
    fn on_tick(_device: &ZigbeeDevice<M, R>, _elapsed_secs: u16, _result: &TickResult) {}

    #[inline]
    fn on_urgent_factory_reset_result(_device: &ZigbeeDevice<M, R>, _result: Result<(), RouterAppError>) {}
}
