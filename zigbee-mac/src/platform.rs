//! Mandatory platform services used by protocol layers.
//!
//! [`Services`] is re-exported at the crate root as `PlatformServices`.

use crate::MacError;
use core::{cell::Cell, future::Future};
use zigbee_crypto::ForwardAesProvider;

/// Clock, delay, and entropy services required by the portable stack.
///
/// Every platform is also a [`ForwardAesProvider`]: by default that yields
/// the software AES core (see [`ForwardAesProvider::forward_cipher`]'s
/// provided default), so a backend that says nothing keeps the exact
/// software crypto behaviour. A platform with an AES accelerator overrides
/// `forward_cipher` — see the Telink MAC's `hardware-aes` implementation —
/// so `zigbee-nwk`/`zigbee-aps` CCM* and AES-MMO key derivation run on
/// hardware without any protocol-layer change and without a second,
/// competing notion of engine ownership.
pub trait Services: ForwardAesProvider {
    /// Delay protocol progress for at least `duration_us` microseconds.
    fn delay_micros(&mut self, duration_us: u32) -> impl Future<Output = ()>;

    /// Fill `output` with cryptographically secure random bytes.
    ///
    /// # Errors
    ///
    /// Backends without a hardware entropy source must return
    /// `MacError::Unsupported` rather than generating predictable key
    /// material; a source that fails returns its error.
    fn fill_random(&mut self, output: &mut [u8]) -> Result<(), MacError>;

    /// Monotonic time in microseconds, wrapping at `u32::MAX`.
    fn monotonic_micros(&self) -> u32;
}

/// Extends a wrapping 32-bit hardware tick counter to 64 bits.
///
/// Callers must sample at least once per raw-counter wrap. Absolute wrap count
/// does not need to survive reset; protocol timeouts only use differences.
pub struct WrappingTickExtender {
    /// The raw counter at the last sample.
    last_ticks: Cell<u32>,
    /// Wraps of the raw counter seen so far: the upper 32 bits.
    wraps:      Cell<u32>,
}

impl WrappingTickExtender {
    /// The 64-bit count of the raw counter value `ticks`, sampled now.
    #[inline]
    pub fn extend(&self, ticks: u32) -> u64 {
        let previous = self.last_ticks.replace(ticks);
        let mut wraps = self.wraps.get();
        if ticks < previous {
            wraps = wraps.wrapping_add(1);
            self.wraps.set(wraps);
        }
        (u64::from(wraps) << 32_u32) | u64::from(ticks)
    }

    /// An extender whose first sample of the raw counter is `initial_ticks`.
    #[inline]
    #[must_use = "the extender is only built"]
    pub const fn new(initial_ticks: u32) -> Self { Self { last_ticks: Cell::new(initial_ticks), wraps: Cell::new(0) } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_extender_preserves_order_across_wrap() {
        let extender = WrappingTickExtender::new(u32::MAX - 5);
        assert_eq!(extender.extend(u32::MAX - 1), u64::from(u32::MAX - 1));
        assert_eq!(extender.extend(3), 0x1_0000_0003);
        assert_eq!(extender.extend(10), 0x1_0000_000A);
    }
}
