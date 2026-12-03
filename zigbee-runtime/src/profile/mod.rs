//! Typed application profiles that own their ZCL cluster instances.
//!
//! The shared [`ProfileComponent`] / [`ApplicationProfile`] traits and
//! [`DeviceProfile`], with one ready-made archetype:
//!
//! - [`range_extender::RangeExtender`] — Basic + Identify for a router-only
//!   Home Automation range extender (the endpoint of the coordinator NCP).

pub mod range_extender;

use crate::{ClusterRef, MAX_CLUSTERS_PER_ENDPOINT, ZigbeeDevice, builder::EndpointBuilder};
use heapless::Vec;
pub use range_extender::RangeExtender;
use zigbee_mac::MacDriver;
use zigbee_zcl::{DeviceId, ZclStatus};

pub const MAX_APPLICATION_CLUSTERS: usize = MAX_CLUSTERS_PER_ENDPOINT;

pub type ApplicationClusters<'a> = Vec<ClusterRef<'a>, MAX_APPLICATION_CLUSTERS>;

/// Maximum number of distinct server cluster IDs one endpoint's profile can
/// expect a remote client to configure Send-direction reporting for. An
/// endpoint cannot have more reportable clusters than it has clusters, so
/// this reuses [`MAX_APPLICATION_CLUSTERS`].
pub const MAX_EXPECTED_REPORT_CLUSTERS: usize = MAX_APPLICATION_CLUSTERS;

/// The exact set of server cluster IDs a profile expects a remote client to
/// configure Send-direction reporting for during its interview.
///
/// Interview completion is defined as *every* one of these being present in
/// the remote-reporting record (see [`crate::remote_reporting`]); a
/// coordinator that configures an unrelated cluster cannot substitute for a
/// missing expected one. This is the shared profile/runtime contract behind
/// [`crate::node::ZigbeeNode::remote_reporting_is_complete`] — the count is
/// derived from it, never hardcoded per platform.
pub type ExpectedReportClusters = Vec<u16, MAX_EXPECTED_REPORT_CLUSTERS>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileError {
    TooManyClusters,
    EndpointMismatch { profile_endpoint: u8, component_endpoint: u8 },
    Reporting(ZclStatus),
}

/// Application-owned clusters and their measurement/reporting policy.
pub trait ProfileComponent {
    fn configure_endpoint(&self, endpoint: EndpointBuilder) -> EndpointBuilder;

    fn collect_clusters<'a>(
        &'a mut self,
        endpoint: u8,
        clusters: &mut ApplicationClusters<'a>,
    ) -> Result<(), ProfileError>;

    /// Exact server cluster IDs this component expects a remote client to
    /// configure Send-direction reporting for on `endpoint`. Push each
    /// expected cluster ID into `out`; a component that expects no reporting
    /// must implement this explicitly and leave `out` unchanged.
    fn expected_report_cluster_ids(&self, out: &mut ExpectedReportClusters);

    /// Number of reportable clusters, derived from
    /// [`expected_report_cluster_ids`](Self::expected_report_cluster_ids) so
    /// the count and the exact ID set can never drift apart.
    fn expected_report_clusters(&self) -> usize {
        let mut ids = ExpectedReportClusters::new();
        self.expected_report_cluster_ids(&mut ids);
        ids.len()
    }

    fn configure_default_reporting<M: MacDriver, R: crate::role::DeviceRole>(
        &self,
        _endpoint: u8,
        _device: &mut ZigbeeDevice<M, R>,
    ) -> Result<(), ProfileError> {
        Ok(())
    }
}

/// Complete endpoint profile used by [`crate::node::ZigbeeNode`].
pub trait ApplicationProfile {
    fn endpoint(&self) -> u8;
    fn profile_id(&self) -> u16;
    fn device_id(&self) -> DeviceId;
    fn configure_endpoint(&self, endpoint: EndpointBuilder) -> EndpointBuilder;

    fn collect_clusters<'a>(&'a mut self, clusters: &mut ApplicationClusters<'a>) -> Result<(), ProfileError>;

    /// Exact server cluster IDs this profile expects a remote client to
    /// configure Send-direction reporting for on its endpoint. Interview
    /// completion checks exact membership of this set — see
    /// [`ExpectedReportClusters`] and
    /// [`crate::node::ZigbeeNode::remote_reporting_is_complete`].
    fn expected_report_cluster_ids(&self, out: &mut ExpectedReportClusters);

    /// Number of reportable clusters, derived from
    /// [`expected_report_cluster_ids`](Self::expected_report_cluster_ids).
    fn expected_report_clusters(&self) -> usize {
        let mut ids = ExpectedReportClusters::new();
        self.expected_report_cluster_ids(&mut ids);
        ids.len()
    }

    fn configure_default_reporting<M: MacDriver, R: crate::role::DeviceRole>(
        &self,
        device: &mut ZigbeeDevice<M, R>,
    ) -> Result<(), ProfileError>;
}

/// Endpoint identity plus a typed cluster component.
pub struct DeviceProfile<C> {
    endpoint:   u8,
    profile_id: u16,
    device_id:  DeviceId,
    component:  C,
}

impl<C> DeviceProfile<C> {
    pub const fn new(endpoint: u8, profile_id: u16, device_id: DeviceId, component: C) -> Self {
        Self { endpoint, profile_id, device_id, component }
    }

    pub const fn component(&self) -> &C { &self.component }

    pub fn component_mut(&mut self) -> &mut C { &mut self.component }
}

impl<C: ProfileComponent> ApplicationProfile for DeviceProfile<C> {
    fn endpoint(&self) -> u8 { self.endpoint }

    fn profile_id(&self) -> u16 { self.profile_id }

    fn device_id(&self) -> DeviceId { self.device_id }

    fn configure_endpoint(&self, endpoint: EndpointBuilder) -> EndpointBuilder {
        self.component.configure_endpoint(endpoint)
    }

    fn collect_clusters<'a>(&'a mut self, clusters: &mut ApplicationClusters<'a>) -> Result<(), ProfileError> {
        self.component.collect_clusters(self.endpoint, clusters)
    }

    fn expected_report_cluster_ids(&self, out: &mut ExpectedReportClusters) {
        self.component.expected_report_cluster_ids(out);
    }

    fn configure_default_reporting<M: MacDriver, R: crate::role::DeviceRole>(
        &self,
        device: &mut ZigbeeDevice<M, R>,
    ) -> Result<(), ProfileError> {
        self.component.configure_default_reporting(self.endpoint, device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zigbee_aps::PROFILE_HOME_AUTOMATION;
    use zigbee_zcl::ClusterId;

    /// A component that owns no cluster and expects a remote client to
    /// configure reporting for three clusters.
    struct Reported;

    impl ProfileComponent for Reported {
        fn configure_endpoint(&self, endpoint: EndpointBuilder) -> EndpointBuilder { endpoint }

        fn collect_clusters<'a>(
            &'a mut self,
            _endpoint: u8,
            _clusters: &mut ApplicationClusters<'a>,
        ) -> Result<(), ProfileError> {
            Ok(())
        }

        fn expected_report_cluster_ids(&self, out: &mut ExpectedReportClusters) {
            for id in [ClusterId::TEMPERATURE, ClusterId::HUMIDITY, ClusterId::POWER_CONFIG] {
                out.push(id.0).unwrap();
            }
        }
    }

    #[test]
    fn interview_completion_requires_exact_expected_clusters() {
        use crate::ZigbeeDevice;
        use zigbee_mac::mock::MockMac;

        let profile = DeviceProfile::new(1, PROFILE_HOME_AUTOMATION, DeviceId::TEMPERATURE_SENSOR, Reported);
        let mut expected = ExpectedReportClusters::new();
        profile.expected_report_cluster_ids(&mut expected);
        assert_eq!(expected.as_slice(), &[ClusterId::TEMPERATURE.0, ClusterId::HUMIDITY.0, ClusterId::POWER_CONFIG.0,]);
        // The derived count must match the exact-ID set exactly.
        assert_eq!(profile.expected_report_clusters(), expected.len());

        let mut device = ZigbeeDevice::builder(MockMac::new([1, 2, 3, 4, 5, 6, 7, 8])).build();
        let ep = profile.endpoint();

        // Only an unrelated Basic cluster configured: not remotely complete.
        device.remote_reporting.record(ep, ClusterId::BASIC.0);
        assert_eq!(device.remote_reporting_coverage(ep, &expected), 0);
        assert!(!device.remote_reporting_covers(ep, &expected));

        // Add two of the three required clusters. Now three distinct clusters
        // are recorded, so a bare `count >= expected_count` check (3 >= 3)
        // would wrongly report the interview complete …
        device.remote_reporting.record(ep, ClusterId::TEMPERATURE.0);
        device.remote_reporting.record(ep, ClusterId::HUMIDITY.0);
        assert_eq!(device.remote_reporting_cluster_count(ep), 3);
        assert_eq!(device.remote_reporting_cluster_count(ep), profile.expected_report_clusters());
        assert_eq!(device.remote_reporting_coverage(ep, &expected), 2);
        // … but exact membership still fails: POWER_CONFIG was never
        // configured and the unrelated BASIC cluster cannot substitute for it.
        assert!(!device.remote_reporting_covers(ep, &expected));

        // Configuring the actually-missing cluster completes the interview.
        device.remote_reporting.record(ep, ClusterId::POWER_CONFIG.0);
        assert_eq!(device.remote_reporting_coverage(ep, &expected), expected.len());
        assert!(device.remote_reporting_covers(ep, &expected));
    }
}
