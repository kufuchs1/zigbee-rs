//! Legacy module re-exporting cluster IDs for backwards compatibility.
#![expect(clippy::pub_use, reason = "the legacy `cluster_id` path re-exports the crate root's cluster identifiers")]

pub use super::{
    ACTIVE_EP_REQ,
    ACTIVE_EP_RSP,
    BIND_REQ,
    BIND_RSP,
    DEVICE_ANNCE,
    MATCH_DESC_REQ,
    MATCH_DESC_RSP,
    MGMT_LEAVE_REQ,
    MGMT_PERMIT_JOINING_REQ,
    MGMT_PERMIT_JOINING_RSP,
    SIMPLE_DESC_REQ,
    SIMPLE_DESC_RSP,
    UNBIND_REQ,
    UNBIND_RSP,
};
