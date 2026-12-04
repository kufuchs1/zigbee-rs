//! Reusable always-on Zigbee end-device, router, and coordinator lifecycle.
//!
//! The public frontends encode the role matrix at compile time:
//!
//! - [`AlwaysOnEndDeviceApp`] owns a non-routing
//!   [`zigbee_runtime::role::EndDevice`] whose receiver remains on while idle;
//! - the `router` feature additionally exposes `RelayRouterApp`,
//!   `ParentRouterApp`, `DistributedRouterApp`, and `CoordinatorApp`, all
//!   backed by a real [`zigbee_mac::ParentMacDriver`]-capable MAC.
//! - `trust-center` adds `TrustCenterCoordinatorApp`, including durable
//!   link-key transactions and centralized Network-Key rotation.
//!
//! Startup and pending-action ticks are also selected statically:
//! End Device, relay, and parent frontends can construct only Network
//! Steering futures; the distributed-router frontend can construct only
//! distributed Network Formation/restart futures; and the coordinator
//! frontend can construct only centralized Network Formation/restart futures.
//! Relay and parent frontends also expose an urgent journal-aware factory
//! reset operation that a product can call directly before `step()`.
//!
//! The crate owns commissioning/resume/rejoin, bounded receive/tick
//! scheduling, durable security checkpoints, APS binding/group persistence,
//! and parent child-table lifecycle. It does not own platform startup, pins,
//! fitted peripherals, product identity, or profile behavior. Every
//! integration capability is statically selected; there is no allocator,
//! trait object, runtime role switch, or generic platform provider.

#![no_std]
// The frontends, capabilities and diagnostics are re-exported at the root,
// where the products name them; the lint on `pub use` sits on the crate, as a
// lint attribute on the `use` itself has no effect.
#![expect(clippy::pub_use, reason = "the application's types are re-exported at the root")]
// `Option::is_some_and` with a const closure in the indicator's const
// functions (`const_option_ops`, `const_closures`). Integer conversions that
// cannot lose bits (`widen`), also in constant contexts
// (`integer_widen_truncate`, `const_trait_impl`).
#![feature(const_closures, const_option_ops, const_trait_impl, integer_widen_truncate)]

// First, because its macros serve the modules after it.
#[macro_use]
mod macros;
mod app;
mod capabilities;
mod children;
mod diagnostics;
mod error;
mod indication;
mod observer;
mod parts;
mod policy;

#[cfg(feature = "trust-center")]
pub use app::TrustCenterCoordinatorApp;
pub use app::{AlwaysOnEndDeviceApp, NoApsTables, PersistentApsTables, StepEvents};
#[doc(hidden)]
pub use app::{ApsRestore, ApsTableLifecycle};
#[cfg(feature = "router")]
pub use app::{CoordinatorApp, DistributedRouterApp, ParentRouterApp, RelayRouterApp};
pub use capabilities::{NoStatus, NoSupervisor, NodeArchetype, RouterStatus, StatusSink, Supervisor};
pub use children::{NoChildren, PersistentChildren};
pub use diagnostics::{DiagnosticEvent, Diagnostics, NoDiagnostics, StackEventSummary, summarize_stack_event};
pub use error::RouterAppError;
pub use indication::{Indication, IndicationStyle, Pattern, Rgb, StatusIndicator, StatusPalette};
pub use observer::{NoObserver, RouterObserver};
pub use parts::RouterParts;
pub use policy::RouterPolicy;
