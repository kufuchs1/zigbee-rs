//! Device departures and child polls for a network co-processor host
//! (`host-passthrough`).
//!
//! A coordinator NCP reports every device that leaves its tables to the
//! host (ZRHP `EVT_DEVICE_LEFT`). Two departures are only visible here:
//!
//! * a neighbour's NWK Leave *indication* (R22 §3.6.1.10.3), the only place
//!   that carries the Leave's rejoin bit;
//! * a child aged out of the neighbour table: an end device that missed its End
//!   Device Timeout, or a router child without Link Status
//!   (`NwkLayer::age_end_device_children`, with the router feature).
//!
//! Each is recorded in a bounded per-layer queue drained by the composition
//! root with `NwkLayer::take_host_departure`. Departures reported through
//! the Trust Center (Update-Device) are the Trust Center runtime's.
//!
//! Every MAC Data Request of a child of this node is recorded as well, with
//! the Frame Pending bit of its MAC ACK where the MAC knows it, in a second
//! bounded queue (`NwkLayer::take_host_poll`): the host learns that a
//! sleepy child is awake (ZRHP `EVT_CHILD_POLL`, rate-limited by the NCP).
//!
//! Without the feature `HostNwkEvents` is zero-sized and the recording
//! hooks expand to nothing, so other images are unchanged.

#[cfg(feature = "host-passthrough")]
use crate::NwkLayer;
#[cfg(feature = "host-passthrough")]
use crate::neighbor::Relationship::{Child, UnauthenticatedChild};
#[cfg(feature = "host-passthrough")]
use core::mem::take;
#[cfg(feature = "host-passthrough")]
use heapless::Deque;
#[cfg(feature = "host-passthrough")]
use zigbee_mac::MacDriver;
#[cfg(feature = "host-passthrough")]
use zigbee_types::{IeeeAddress, MacAddress, ShortAddress};

/// Run a host-departure hook (`host-passthrough`); without the feature the
/// hook is not compiled at all.
#[cfg(feature = "host-passthrough")]
macro_rules! host_event {
    ($hook:expr) => {
        $hook
    };
}
/// Without `host-passthrough` the hook is not compiled at all.
#[cfg(not(feature = "host-passthrough"))]
macro_rules! host_event {
    ($hook:expr) => {};
}

/// Departures held until the composition root drains them.
#[cfg(feature = "host-passthrough")]
pub const HOST_DEPARTURE_QUEUE_LEN: usize = 16;

/// Child polls held until the composition root drains them (after every
/// stack step; one step services at most a few polls). When full, the
/// oldest poll is dropped: the newest says more about who is awake.
#[cfg(feature = "host-passthrough")]
pub const HOST_POLL_QUEUE_LEN: usize = 8;

/// One MAC Data Request of a child of this node.
#[cfg(feature = "host-passthrough")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NwkChildPoll {
    /// Frame Pending of the MAC ACK to this poll; `None` when the MAC does
    /// not know it exactly ([`crate::ChildPoll::ack_frame_pending`]).
    pub ack_frame_pending: Option<bool>,
    /// The child's short address.
    pub short_address:     ShortAddress,
}

/// Why a device left this node's tables.
#[cfg(feature = "host-passthrough")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "kufuchs1/pmg24_rust matches every cause and builds `Leave` in its tests; the wildcard arm belongs to the \
              integration step"
)]
pub enum NwkDepartureCause {
    /// A child of this node aged out: an end device missed its End Device
    /// Timeout, or a router child stopped sending Link Status.
    ChildTimedOut,
    /// It announced its departure with a NWK Leave.
    Leave {
        /// The Leave's rejoin bit: it expects to rejoin the same network.
        rejoin: bool,
    },
}

/// One device that left this node's tables.
#[cfg(feature = "host-passthrough")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NwkDeparture {
    /// Why it left.
    pub cause:         NwkDepartureCause,
    /// It was a child of this node.
    pub child:         bool,
    /// Its IEEE address when this node knew it (neighbour table or address
    /// map).
    pub ieee_address:  Option<IeeeAddress>,
    /// Its (former) short address.
    pub short_address: ShortAddress,
}

/// The bounded departure and poll queues; zero-sized without
/// `host-passthrough`.
pub(crate) struct HostNwkEvents {
    /// Departures lost because the queue was full, since the last drain.
    #[cfg(feature = "host-passthrough")]
    dropped:       u16,
    /// Child polls, oldest first.
    #[cfg(feature = "host-passthrough")]
    polls:         Deque<NwkChildPoll, HOST_POLL_QUEUE_LEN>,
    /// Child polls lost because the queue was full, since the last drain.
    #[cfg(feature = "host-passthrough")]
    polls_dropped: u16,
    /// Departures, oldest first.
    #[cfg(feature = "host-passthrough")]
    queue:         Deque<NwkDeparture, HOST_DEPARTURE_QUEUE_LEN>,
}

impl HostNwkEvents {
    /// Empty queues.
    pub(crate) const fn new() -> Self {
        Self {
            #[cfg(feature = "host-passthrough")]
            dropped:                                            0,
            #[cfg(feature = "host-passthrough")]
            polls:                                              Deque::new(),
            #[cfg(feature = "host-passthrough")]
            polls_dropped:                                      0,
            #[cfg(feature = "host-passthrough")]
            queue:                                              Deque::new(),
        }
    }

    /// Record `departure`, or count it as lost when the queue is full.
    #[cfg(feature = "host-passthrough")]
    fn push(&mut self, departure: NwkDeparture) {
        if self.queue.push_back(departure).is_err() {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

#[cfg(feature = "host-passthrough")]
impl<M: MacDriver> NwkLayer<M> {
    /// Forget recorded departures and polls (the network was left or
    /// reset).
    #[inline]
    pub fn clear_host_departures(&mut self) {
        self.host_events.queue.clear();
        self.host_events.dropped = 0;
        self.host_events.polls.clear();
        self.host_events.polls_dropped = 0;
    }

    /// Record children evicted by
    /// [`age_end_device_children`](Self::age_end_device_children).
    pub(crate) fn host_note_aged(&mut self, evicted: &[ShortAddress]) {
        for &short in evicted {
            // The neighbour entry is gone; the address map may still know it.
            let ieee_address = self.address_map.ieee_of(short);
            self.host_events.push(NwkDeparture {
                cause: NwkDepartureCause::ChildTimedOut,
                child: true,
                ieee_address,
                short_address: short,
            });
        }
    }

    /// Record a Leave indication from `src`, before its neighbour entry is
    /// removed.
    pub(crate) fn host_note_leave(&mut self, src: ShortAddress, rejoin: bool) {
        let child = self
            .neighbors
            .find_by_short(src)
            .is_some_and(|entry| matches!(entry.relationship, Child | UnauthenticatedChild));
        let ieee_address = self.find_ieee_by_short(src);
        self.host_events.push(NwkDeparture {
            cause: NwkDepartureCause::Leave { rejoin },
            child,
            ieee_address,
            short_address: src,
        });
    }

    /// Record a MAC Data Request from `source` if it is a child of this
    /// node.
    pub(crate) fn host_note_poll(&mut self, source: &MacAddress, ack_frame_pending: Option<bool>) {
        let Some(short_address) = self.known_child_short(source) else {
            return;
        };
        let events = &mut self.host_events;
        if events.polls.is_full() && events.polls.pop_front().is_some() {
            events.polls_dropped = events.polls_dropped.saturating_add(1);
        }
        // The queue has room now: the push cannot fail.
        events.polls.push_back(NwkChildPoll { ack_frame_pending, short_address }).unwrap_or_else(drop);
    }

    /// Oldest recorded departure (`host-passthrough`).
    #[inline]
    pub fn take_host_departure(&mut self) -> Option<NwkDeparture> { self.host_events.queue.pop_front() }

    /// Departures lost because the queue was full, since the last call.
    #[inline]
    pub fn take_host_departures_dropped(&mut self) -> u16 { take(&mut self.host_events.dropped) }

    /// Oldest recorded child poll (`host-passthrough`).
    #[inline]
    pub fn take_host_poll(&mut self) -> Option<NwkChildPoll> { self.host_events.polls.pop_front() }

    /// Child polls lost because the queue was full, since the last call.
    #[inline]
    pub fn take_host_polls_dropped(&mut self) -> u16 { take(&mut self.host_events.polls_dropped) }
}
