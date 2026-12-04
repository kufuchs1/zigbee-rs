//! Core types shared across the zigbee-rs stack.
//!
//! Re-exports IEEE 802.15.4 types and defines Zigbee-specific
//! addressing, channel, and PIB types used by the MAC trait.

#![no_std]
// Const trait implementations of the standard library, so that const
// functions use the methods of Option, `From` and slice indexing like the
// rest of the code, and `==` on the address and channel types
// (`derive_const`), instead of matches.
#![feature(const_closures, const_cmp, const_convert, const_index, const_option_ops, const_trait_impl, derive_const)]

use core::{future::Future, mem::MaybeUninit, pin::Pin};

/// Await a sub-future through a `Pin<&mut dyn Future>` so its poll code is
/// emitted once behind a vtable instead of being inlined into the caller's
/// coroutine.
///
/// This is the crate-shared form of the outlining boundary that
/// `zigbee-runtime` established for its tick and receive paths. The future is
/// still pinned in the caller's own coroutine frame, where an inline `.await`
/// would also have put it, so the cost is one static vtable, one indirect call
/// and whatever the coroutine layout can no longer overlap.
///
/// It must stay a macro. Wrapping the same thing in a generic `async fn` makes
/// the caller hold the moved-from temporary *and* the wrapper coroutine across
/// the await, so every outlined future's state is stored twice.
///
/// Reach for it when a large sub-future is awaited **from inside a loop**: the
/// coroutine's resume dispatch re-emits the loop body at every resume edge, so
/// an inlined body is duplicated even though the frame holds only one copy of
/// its state. On a small leaf call, or where LLVM already refuses to inline the
/// callee, the vtable and the indirect call cost more than the inlining saves —
/// always measure the linked image before and after.
#[macro_export]
macro_rules! await_out_of_line {
    ($future:expr) => {{
        let future = ::core::pin::pin!($future);
        let future: ::core::pin::Pin<&mut dyn ::core::future::Future<Output = _>> = future;
        future.await
    }};
}

/// Await a sub-future that is constructed directly in its pinned slot.
///
/// A plain `.await` on an `async fn` call whose constructor LLVM keeps out of
/// line returns the whole sub-future into a temporary of the caller's poll
/// function and then copies it into the caller's coroutine state. That
/// temporary is as large as the sub-future and stays reserved in the caller's
/// poll frame, which is live under every deeper poll of a nested chain.
///
/// This form builds the sub-future inside [`emplace_future`], a short
/// synchronous frame that has already returned before the first poll, and
/// then polls it in place with ordinary static dispatch. Use it only where a
/// measured large construct-then-move copy sits on a deep poll chain; the
/// per-site constructor costs a few bytes of flash.
#[macro_export]
macro_rules! await_in_place {
    ($future:expr) => {{
        let slot = ::core::pin::pin!(::core::option::Option::None);
        $crate::emplace_future(slot, || $future).await
    }};
}

/// IEEE 802.15.4 extended address (EUI-64).
pub type IeeeAddress = [u8; 8];

/// IEEE 802.15.4 short address (16-bit network address).
#[derive(Debug, Clone, Copy, Eq, Hash, Default)]
#[derive_const(PartialEq)]
#[repr(transparent)]
pub struct ShortAddress(u16);

impl ShortAddress {
    /// Every device on the network (`0xFFFF`).
    pub const BROADCAST: Self = Self(0xFFFF);
    /// Every router and the coordinator (`0xFFFC`).
    pub const BROADCAST_ROUTERS_AND_COORDINATOR: Self = Self(0xFFFC);
    /// Every device whose receiver is on when idle (`0xFFFD`).
    pub const BROADCAST_RX_ON_WHEN_IDLE: Self = Self(0xFFFD);
    /// The coordinator's address (`0x0000`).
    pub const COORDINATOR: Self = Self(0x0000);
    /// No short address assigned yet (`0xFFFE`).
    pub const UNASSIGNED: Self = Self(0xFFFE);

    /// The address as its 16-bit value.
    #[inline]
    #[must_use = "the address is only read"]
    pub const fn get(self) -> u16 { self.0 }

    /// The short address `raw`.
    #[inline]
    #[must_use = "the address is only built"]
    pub const fn new(raw: u16) -> Self { Self(raw) }
}

/// PAN identifier (16-bit).
#[derive(Debug, Clone, Copy, Eq, Hash, Default)]
#[derive_const(PartialEq)]
#[repr(transparent)]
pub struct PanId(u16);

impl PanId {
    /// Every PAN (`0xFFFF`).
    pub const BROADCAST: Self = Self(0xFFFF);

    /// The identifier as its 16-bit value.
    #[inline]
    #[must_use = "the identifier is only read"]
    pub const fn get(self) -> u16 { self.0 }

    /// The PAN identifier `raw`.
    #[inline]
    #[must_use = "the identifier is only built"]
    pub const fn new(raw: u16) -> Self { Self(raw) }
}

/// MAC address — either short (16-bit) or extended (64-bit).
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[non_exhaustive]
pub enum MacAddress {
    /// An extended address in a PAN.
    Extended(PanId, IeeeAddress),
    /// A short address in a PAN.
    Short(PanId, ShortAddress),
}

impl MacAddress {
    /// The PAN the address is in.
    #[inline]
    #[must_use = "the PAN identifier is only read"]
    pub const fn pan_id(&self) -> PanId {
        match *self {
            Self::Extended(pan, _) | Self::Short(pan, _) => pan,
        }
    }
}

/// 802.15.4 channel number (11-26 for 2.4 GHz Zigbee).
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[repr(u8)]
#[non_exhaustive]
pub enum Channel {
    /// Channel 11, 2405 MHz.
    Ch11 = 11,
    /// Channel 12, 2410 MHz.
    Ch12 = 12,
    /// Channel 13, 2415 MHz.
    Ch13 = 13,
    /// Channel 14, 2420 MHz.
    Ch14 = 14,
    /// Channel 15, 2425 MHz.
    Ch15 = 15,
    /// Channel 16, 2430 MHz.
    Ch16 = 16,
    /// Channel 17, 2435 MHz.
    Ch17 = 17,
    /// Channel 18, 2440 MHz.
    Ch18 = 18,
    /// Channel 19, 2445 MHz.
    Ch19 = 19,
    /// Channel 20, 2450 MHz.
    Ch20 = 20,
    /// Channel 21, 2455 MHz.
    Ch21 = 21,
    /// Channel 22, 2460 MHz.
    Ch22 = 22,
    /// Channel 23, 2465 MHz.
    Ch23 = 23,
    /// Channel 24, 2470 MHz.
    Ch24 = 24,
    /// Channel 25, 2475 MHz.
    Ch25 = 25,
    /// Channel 26, 2480 MHz.
    Ch26 = 26,
}

impl Channel {
    /// The sixteen 2.4 GHz channels, in ascending order.
    pub const ALL: [Self; 16] = [
        Self::Ch11,
        Self::Ch12,
        Self::Ch13,
        Self::Ch14,
        Self::Ch15,
        Self::Ch16,
        Self::Ch17,
        Self::Ch18,
        Self::Ch19,
        Self::Ch20,
        Self::Ch21,
        Self::Ch22,
        Self::Ch23,
        Self::Ch24,
        Self::Ch25,
        Self::Ch26,
    ];

    /// The channel numbered `n`, if it is a 2.4 GHz channel (11 to 26).
    #[inline]
    #[must_use = "the channel is only looked up"]
    pub const fn from_number(n: u8) -> Option<Self> {
        n.checked_sub(Self::Ch11.number()).and_then(const |index| Self::ALL.get(usize::from(index))).copied()
    }

    /// The channel's number (11 to 26).
    #[inline]
    #[must_use = "the number is only read"]
    pub const fn number(self) -> u8 {
        match self {
            Self::Ch11 => 11,
            Self::Ch12 => 12,
            Self::Ch13 => 13,
            Self::Ch14 => 14,
            Self::Ch15 => 15,
            Self::Ch16 => 16,
            Self::Ch17 => 17,
            Self::Ch18 => 18,
            Self::Ch19 => 19,
            Self::Ch20 => 20,
            Self::Ch21 => 21,
            Self::Ch22 => 22,
            Self::Ch23 => 23,
            Self::Ch24 => 24,
            Self::Ch25 => 25,
            Self::Ch26 => 26,
        }
    }
}

// `from_number` hands back the channel of each number from 11 to 26, with
// that number, and no channel for every other octet.
const _: () = {
    let mut number: u8 = 0;
    loop {
        assert!(
            match Channel::from_number(number) {
                Some(found) => found.number() == number,
                None => number < 11 || number > 26,
            },
            "a channel number does not round-trip"
        );
        if number == u8::MAX {
            break;
        }
        number = number.strict_add(1);
    }
};

/// Bitmask of channels (bits 11..26 for 2.4 GHz).
#[derive(Debug, Clone, Copy, Eq, Default)]
#[derive_const(PartialEq)]
pub struct ChannelMask(u32);

impl ChannelMask {
    /// All 2.4 GHz Zigbee channels (11-26).
    pub const ALL_2_4GHZ: Self = Self(0x07FF_F800);
    /// Zigbee preferred channels: 11, 14, 15, 19, 20, 24, 25.
    pub const PREFERRED: Self = Self((1 << 11) | (1 << 14) | (1 << 15) | (1 << 19) | (1 << 20) | (1 << 24) | (1 << 25));

    /// The mask's bits: bit `n` stands for channel `n`.
    #[inline]
    #[must_use = "the bits are only read"]
    pub const fn bits(self) -> u32 { self.0 }

    /// Whether the mask has `channel`'s bit set.
    #[inline]
    #[must_use = "the membership is only read"]
    pub const fn contains(self, channel: Channel) -> bool { self.0 & (1 << channel.number()) != 0 }

    /// The 2.4 GHz channels in the mask, in ascending order.
    #[inline]
    pub fn iter(self) -> impl Iterator<Item = Channel> {
        Channel::ALL.into_iter().filter(move |&channel| self.contains(channel))
    }

    /// The mask with the bits `bits`: bit `n` stands for channel `n`.
    #[inline]
    #[must_use = "the mask is only built"]
    pub const fn new(bits: u32) -> Self { Self(bits) }
}

/// Transmit power in dBm.
#[derive(Debug, Clone, Copy, Eq, Default)]
#[derive_const(PartialEq)]
pub struct TxPower(i8);

impl TxPower {
    /// The power in dBm.
    #[inline]
    #[must_use = "the power is only read"]
    pub const fn dbm(self) -> i8 { self.0 }

    /// A power of `dbm` dBm.
    #[inline]
    #[must_use = "the power is only built"]
    pub const fn new(dbm: i8) -> Self { Self(dbm) }
}

/// Construct a future directly in its pinned slot; see [`await_in_place!`].
#[doc(hidden)]
#[inline(never)]
pub fn emplace_future<F, M>(slot: Pin<&mut Option<F>>, make: M) -> Pin<&mut F>
where
    F: Future,
    M: FnOnce() -> F,
{
    // SAFETY: `Option::insert` drops the slot's previous content in place, as
    // `Pin::set` does, and moves nothing out of it; the future it returns stays
    // in the pinned slot, the projection `Option::as_pin_mut` makes as well.
    unsafe { slot.map_unchecked_mut(|option| option.insert(make())) }
}

/// Initialize one field of a value under construction in caller-provided
/// storage, from a short frame of its own.
///
/// A `write_into`-style constructor that writes every field with
/// `ptr.write(Table::new())` reserves a temporary for each table in its own
/// frame, and the optimizer does not overlap them: the frame becomes the sum
/// of the tables, nested under every layer above it. This helper builds one
/// field per call: `slot` is `dereferenceable` and `noalias`, so `make` can
/// usually build the value in place, and at worst its temporary is a single
/// table in a frame that has returned before the next field is built.
///
/// # Safety
/// `field` must be valid for writes and properly aligned for `T` (a field
/// of storage that is being initialized). Any previous value is
/// overwritten without being dropped.
#[inline(never)]
pub unsafe fn init_field<T, M>(field: *mut T, make: M)
where
    M: FnOnce() -> T,
{
    // SAFETY: the caller guarantees `field` is valid and aligned;
    // `MaybeUninit<T>` has the layout of `T` and no validity invariant.
    let slot = unsafe { &mut *field.cast::<MaybeUninit<T>>() };
    slot.write(make());
}
