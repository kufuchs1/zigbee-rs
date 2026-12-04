//! Typed lifecycle diagnostics with a statically selected backend.

use crate::{NodeArchetype, RouterAppError};
use zigbee_nwk::NwkStatus;
#[cfg(feature = "green-power")]
use zigbee_runtime::gp_store::GpStoreError;
use zigbee_runtime::{
    aps_table_store::ApsTableStoreError,
    child_store::ChildStoreError,
    event_loop::{StackEvent, StartError},
};

/// Copyable application-facing summary of every current [`StackEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StackEventSummary {
    ApsSecurityIndication,
    AttributeReport {
        src_addr:   u16,
        endpoint:   u8,
        cluster_id: u16,
        attr_id:    u16,
    },
    BasicResetToFactoryDefaults,
    CommandReceived {
        src_addr:        u16,
        source_endpoint: u8,
        endpoint:        u8,
        cluster_id:      u16,
        command_id:      u8,
        seq_number:      u8,
    },
    CommissioningComplete {
        success: bool,
    },
    DefaultResponse {
        src_addr:   u16,
        endpoint:   u8,
        cluster_id: u16,
        command_id: u8,
        status:     u8,
    },
    DeviceAnnounced {
        address:       [u8; 8],
        short_address: u16,
        capabilities:  u8,
    },
    Joined {
        short_address: u16,
        channel:       u8,
        pan_id:        u16,
    },
    LeaveRequested,
    Left,
    OtaComplete,
    OtaDelayedActivation {
        delay_secs: u32,
    },
    OtaFailed,
    OtaImageAvailable {
        version: u32,
        size:    u32,
    },
    OtaProgress {
        percent: u8,
    },
    PermitJoinChanged {
        open: bool,
    },
    RejoinRequested,
    ReportSent,
    ReportingConfigured {
        src_addr:            u16,
        source_endpoint:     u8,
        endpoint:            u8,
        cluster_id:          u16,
        configured_clusters: usize,
    },
}

/// Semantic lifecycle diagnostics emitted by the shared router application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiagnosticEvent {
    ApsTablesCleared,
    ApsTablesDiscarded {
        error: ApsTableStoreError,
    },
    ApsTablesRestored {
        count: usize,
    },
    ApsTablesSaved,
    /// Factory-new after an explicit Leave; no automatic network search until
    /// the composition root requests commissioning.
    AwaitingCommissioningRequest,
    ChildRemovalCompleted {
        child_address: [u8; 8],
        short_address: u16,
        attempts:      u8,
        delivered:     bool,
    },
    ChildRemovalRetry {
        child_address: [u8; 8],
        short_address: u16,
        attempts:      u8,
        error:         NwkStatus,
    },
    ChildRemovalStaged {
        child_address: [u8; 8],
    },
    ChildTableCleared,
    ChildTableDiscarded {
        error: ChildStoreError,
    },
    ChildTableSaved,
    ChildrenRestored {
        count: usize,
    },
    CommissioningAttempt {
        archetype: NodeArchetype,
        attempt:   u32,
    },
    /// The composition root explicitly requested commissioning.
    CommissioningRequested,
    DefaultReportingConfigured,
    FactoryReset,
    Fatal(RouterAppError),
    FrameReceived,
    #[cfg(feature = "green-power")]
    GpProxyTableCleared,
    #[cfg(feature = "green-power")]
    GpProxyTableDiscarded {
        error: GpStoreError,
    },
    #[cfg(feature = "green-power")]
    GpProxyTableRestored {
        count: usize,
    },
    #[cfg(feature = "green-power")]
    GpProxyTableSaved,
    InitializationStarted {
        archetype: NodeArchetype,
    },
    NetworkReady {
        archetype:     NodeArchetype,
        short_address: u16,
        channel:       u8,
        pan_id:        u16,
    },
    RetryScheduled {
        attempt:  u32,
        delay_ms: u32,
    },
    RunAgain {
        delay_ms: u32,
    },
    SecureRejoinFailed {
        error:    StartError,
        failures: u8,
    },
    SecureRejoinLimitReached {
        failures: u8,
    },
    SecureRejoinPending {
        failures: u8,
    },
    SecureRejoinRetryFailed {
        failures: u8,
    },
    SecureRejoinSucceeded {
        short_address: u16,
    },
    SecurityCheckpoint {
        changed: bool,
    },
    StackEvent(StackEventSummary),
    StartFailed {
        error: StartError,
    },
}

/// The statically selected sink of the lifecycle's diagnostic events.
pub trait Diagnostics {
    /// Takes one diagnostic event; bounded and nonblocking.
    fn record(&mut self, event: DiagnosticEvent);
}

/// No diagnostics: every event is dropped.
#[derive(Debug, Default, Clone, Copy)]
#[expect(
    clippy::exhaustive_structs,
    reason = "products (kufuchs1/pmg24_rust) and the lifecycle tests pass the unit value `NoDiagnostics`"
)]
pub struct NoDiagnostics;

impl Diagnostics for NoDiagnostics {
    #[inline]
    fn record(&mut self, _event: DiagnosticEvent) {}
}

/// Summarize a stack event without taking ownership from [`crate::StepEvents`].
///
/// The match is deliberately exhaustive so adding a runtime event requires an
/// explicit application decision.
#[inline]
#[must_use = "the summary is only built"]
pub const fn summarize_stack_event(event: &StackEvent) -> StackEventSummary {
    match *event {
        StackEvent::Joined { short_address, channel, pan_id } => {
            StackEventSummary::Joined { short_address, channel, pan_id }
        },
        StackEvent::Left => StackEventSummary::Left,
        StackEvent::AttributeReport { src_addr, endpoint, cluster_id, attr_id } => {
            StackEventSummary::AttributeReport { src_addr, endpoint, cluster_id, attr_id }
        },
        StackEvent::CommandReceived {
            src_addr,
            source_endpoint,
            endpoint,
            cluster_id,
            command_id,
            seq_number,
            frame_type: _,
            payload: _,
        } => StackEventSummary::CommandReceived {
            src_addr,
            source_endpoint,
            endpoint,
            cluster_id,
            command_id,
            seq_number,
        },
        StackEvent::CommissioningComplete { success } => StackEventSummary::CommissioningComplete { success },
        StackEvent::DefaultResponse { src_addr, endpoint, cluster_id, command_id, status } => {
            StackEventSummary::DefaultResponse { src_addr, endpoint, cluster_id, command_id, status }
        },
        StackEvent::ReportingConfigured { src_addr, source_endpoint, endpoint, cluster_id, configured_clusters } => {
            StackEventSummary::ReportingConfigured {
                src_addr,
                source_endpoint,
                endpoint,
                cluster_id,
                configured_clusters,
            }
        },
        StackEvent::PermitJoinChanged { open } => StackEventSummary::PermitJoinChanged { open },
        StackEvent::ApsSecurityIndication(_) => StackEventSummary::ApsSecurityIndication,
        StackEvent::DeviceAnnounced { address, short_address, capabilities } => {
            StackEventSummary::DeviceAnnounced { address, short_address: short_address.get(), capabilities }
        },
        StackEvent::ReportSent => StackEventSummary::ReportSent,
        StackEvent::OtaImageAvailable { version, size } => StackEventSummary::OtaImageAvailable { version, size },
        StackEvent::OtaProgress { percent } => StackEventSummary::OtaProgress { percent },
        StackEvent::OtaComplete => StackEventSummary::OtaComplete,
        StackEvent::OtaFailed => StackEventSummary::OtaFailed,
        StackEvent::OtaDelayedActivation { delay_secs } => StackEventSummary::OtaDelayedActivation { delay_secs },
        StackEvent::BasicResetToFactoryDefaults => StackEventSummary::BasicResetToFactoryDefaults,
        StackEvent::LeaveRequested => StackEventSummary::LeaveRequested,
        StackEvent::RejoinRequested => StackEventSummary::RejoinRequested,
    }
}
