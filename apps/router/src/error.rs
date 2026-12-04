//! Router application errors.

use core::fmt;
use zigbee_mac::MacError;
use zigbee_nwk::DeviceType;
#[cfg(feature = "green-power")]
use zigbee_runtime::gp_store;
#[cfg(feature = "trust-center")]
use zigbee_runtime::trust_center_runtime;
use zigbee_runtime::{aps_table_store, binding_persistence, child_store, event_loop::StartError, node, security_store};

/// Why a lifecycle operation of the router application failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouterAppError {
    /// The lifecycle was initialized already.
    AlreadyInitialized,
    /// The selected APS-table lifecycle requires receiving application link
    /// keys, but this product did not select that optional capability.
    ApplicationLinkKeyInstallationUnavailable,
    /// The durable APS binding/group tables failed.
    ApsTables(aps_table_store::Error),
    /// Binding persistence failed.
    Binding(binding_persistence::Error),
    /// The durable child table failed.
    ChildStore(child_store::Error),
    /// Green Power Proxy Table persistence failed.
    #[cfg(feature = "green-power")]
    GreenPower(gp_store::Error),
    /// `green-power` is enabled but the product gave no Proxy Table store;
    /// GP 1.1 requires the Proxy Table to survive a reboot.
    #[cfg(feature = "green-power")]
    GreenPowerStoreMissing,
    /// The policy is invalid, or the supervisor's watchdog window is zero.
    InvalidPolicy,
    /// The runtime asked to run again after a delay beyond the longest
    /// relative delay of the 32-bit microsecond clock.
    InvalidRunAgainDelay {
        /// The requested delay.
        delay_ms: u32,
    },
    /// The MAC failed.
    Mac(MacError),
    /// The runtime node failed.
    Node(node::Error),
    /// An always-on lifecycle was given a sleepy or receiver-off device.
    NotAlwaysOnDevice,
    /// The lifecycle was not initialized yet.
    NotInitialized,
    /// The durable security state failed.
    Security(security_store::Error),
    /// A commissioning attempt, rejoin or factory reset failed.
    Start(StartError),
    /// The Trust Center failed.
    #[cfg(feature = "trust-center")]
    TrustCenter(trust_center_runtime::Error),
    /// The node's device type does not match the frontend.
    WrongDeviceType {
        /// The frontend's device type.
        expected: DeviceType,
        /// The node's device type.
        actual:   DeviceType,
    },
}

impl fmt::Display for RouterAppError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::AlreadyInitialized => f.write_str("the lifecycle was initialized already"),
            Self::ApplicationLinkKeyInstallationUnavailable => {
                f.write_str("the APS-table lifecycle needs application link keys, which this product did not select")
            },
            Self::ApsTables(_) => f.write_str("the durable APS binding and group tables failed"),
            Self::Binding(_) => f.write_str("binding persistence failed"),
            Self::ChildStore(_) => f.write_str("the durable child table failed"),
            #[cfg(feature = "green-power")]
            Self::GreenPower(_) => f.write_str("Green Power Proxy Table persistence failed"),
            #[cfg(feature = "green-power")]
            Self::GreenPowerStoreMissing => {
                f.write_str("`green-power` is enabled but the product gave no Proxy Table store")
            },
            Self::InvalidPolicy => f.write_str("the policy or the supervisor's watchdog window is invalid"),
            Self::InvalidRunAgainDelay { delay_ms } => {
                write!(f, "the runtime asked to run again after {delay_ms} ms, beyond the clock's range")
            },
            Self::Mac(_) => f.write_str("the MAC failed"),
            Self::Node(_) => f.write_str("the runtime node failed"),
            Self::NotAlwaysOnDevice => f.write_str("an always-on lifecycle was given a sleepy or receiver-off device"),
            Self::NotInitialized => f.write_str("the lifecycle was not initialized yet"),
            Self::Security(error) => write!(f, "the durable security state failed: {error}"),
            Self::Start(_) => f.write_str("a commissioning attempt, rejoin or factory reset failed"),
            #[cfg(feature = "trust-center")]
            Self::TrustCenter(_) => f.write_str("the Trust Center failed"),
            Self::WrongDeviceType { expected: _, actual: _ } => {
                f.write_str("the node's device type does not match the frontend")
            },
        }
    }
}

impl From<node::Error> for RouterAppError {
    #[inline]
    fn from(error: node::Error) -> Self { Self::Node(error) }
}

#[cfg(feature = "green-power")]
impl From<gp_store::Error> for RouterAppError {
    #[inline]
    fn from(error: gp_store::Error) -> Self { Self::GreenPower(error) }
}

impl From<security_store::Error> for RouterAppError {
    #[inline]
    fn from(error: security_store::Error) -> Self { Self::Security(error) }
}

impl From<child_store::Error> for RouterAppError {
    #[inline]
    fn from(error: child_store::Error) -> Self { Self::ChildStore(error) }
}

impl From<aps_table_store::Error> for RouterAppError {
    #[inline]
    fn from(error: aps_table_store::Error) -> Self { Self::ApsTables(error) }
}

impl From<binding_persistence::Error> for RouterAppError {
    #[inline]
    fn from(error: binding_persistence::Error) -> Self { Self::Binding(error) }
}

impl From<MacError> for RouterAppError {
    #[inline]
    fn from(error: MacError) -> Self { Self::Mac(error) }
}

#[cfg(feature = "trust-center")]
impl From<trust_center_runtime::Error> for RouterAppError {
    #[inline]
    fn from(error: trust_center_runtime::Error) -> Self { Self::TrustCenter(error) }
}
