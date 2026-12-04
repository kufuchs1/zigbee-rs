//! Comprehensive cluster tests — exercises every cluster's `handle_command()`,
//! attribute store, setters, and edge cases (malformed payloads, unsupported
//! commands, capacity limits, state machines).

/// Basic cluster (0x0000).
mod basic;
/// Default Response parsing/serialization.
mod default_response;
/// Groups cluster (0x0004).
mod groups;
/// Identify cluster (0x0003).
mod identify;
/// Measurement cluster: Temperature.
mod measurement;
/// On/Off cluster (0x0006) — advanced commands.
mod on_off;
