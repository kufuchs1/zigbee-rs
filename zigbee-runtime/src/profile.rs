//! Typed application profiles that own their ZCL cluster instances.
//!
//! The shared [`ProfileComponent`] / [`ApplicationProfile`] traits and
//! [`DeviceProfile`], with one ready-made archetype:
//!
//! - [`range_extender::RangeExtender`] — Basic + Identify for a router-only
//!   Home Automation range extender (the endpoint of the coordinator NCP).

pub mod range_extender;

use crate::{ClusterRef, MAX_CLUSTERS_PER_ENDPOINT, ZigbeeDevice, builder::EndpointBuilder, role::DeviceRole};
use heapless::Vec;
pub use range_extender::RangeExtender;
use zigbee_mac::MacDriver;
use zigbee_zcl::{DeviceId, ZclStatus};

/// Most clusters one profile hands to the runtime: one endpoint's worth.
pub const MAX_APPLICATION_CLUSTERS: usize = MAX_CLUSTERS_PER_ENDPOINT;

/// Maximum number of distinct server cluster IDs one endpoint's profile can
/// expect a remote client to configure Send-direction reporting for.
///
/// An endpoint cannot have more reportable clusters than it has clusters, so
/// this reuses [`MAX_APPLICATION_CLUSTERS`].
pub const MAX_EXPECTED_REPORT_CLUSTERS: usize = MAX_APPLICATION_CLUSTERS;

/// The cluster instances a profile lends to the runtime for dispatch.
pub type ApplicationClusters<'clusters> = Vec<ClusterRef<'clusters>, MAX_APPLICATION_CLUSTERS>;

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

/// Why a profile could not be installed on its endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "public name carried by `node::NodeError::Profile` and returned by `ZigbeeNode::configure_default_reporting`, \
              which apps/router converts; a rename belongs to the integration step"
)]
pub enum ProfileError {
    /// A component was handed an endpoint other than the profile's.
    EndpointMismatch {
        /// The endpoint the component serves.
        component_endpoint: u8,
        /// The endpoint the profile serves.
        profile_endpoint:   u8,
    },
    /// The reporting engine refused a default reporting configuration.
    Reporting(ZclStatus),
    /// The profile owns more clusters than [`MAX_APPLICATION_CLUSTERS`].
    TooManyClusters,
}

/// Application-owned clusters and their measurement/reporting policy.
#[expect(
    clippy::module_name_repetitions,
    reason = "public trait implemented by the profile archetypes and used as a bound by `DeviceProfile`; a rename \
              belongs to the integration step"
)]
pub trait ProfileComponent {
    /// Lend the component's cluster instances for `endpoint` to the runtime.
    ///
    /// # Errors
    ///
    /// [`ProfileError::TooManyClusters`] if `clusters` cannot take them all,
    /// [`ProfileError::EndpointMismatch`] if the component does not serve
    /// `endpoint`.
    fn collect_clusters<'clusters>(
        &'clusters mut self,
        endpoint: u8,
        clusters: &mut ApplicationClusters<'clusters>,
    ) -> Result<(), ProfileError>;

    /// Install the component's default reporting configuration on `endpoint`.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Reporting`] if the reporting engine refuses one.
    #[inline]
    fn configure_default_reporting<M, R>(
        &self,
        _endpoint: u8,
        _device: &mut ZigbeeDevice<M, R>,
    ) -> Result<(), ProfileError>
    where
        M: MacDriver,
        R: DeviceRole,
    {
        Ok(())
    }

    /// Declare the component's clusters on the endpoint being built.
    fn configure_endpoint(&self, endpoint: EndpointBuilder) -> EndpointBuilder;

    /// Exact server cluster IDs this component expects a remote client to
    /// configure Send-direction reporting for on `endpoint`. Push each
    /// expected cluster ID into `out`; a component that expects no reporting
    /// must implement this explicitly and leave `out` unchanged.
    fn expected_report_cluster_ids(&self, out: &mut ExpectedReportClusters);

    /// Number of reportable clusters, derived from
    /// [`expected_report_cluster_ids`](Self::expected_report_cluster_ids) so
    /// the count and the exact ID set can never drift apart.
    #[inline]
    fn expected_report_clusters(&self) -> usize {
        let mut ids = ExpectedReportClusters::new();
        self.expected_report_cluster_ids(&mut ids);
        ids.len()
    }
}

/// Complete endpoint profile used by [`crate::node::ZigbeeNode`].
#[expect(
    clippy::module_name_repetitions,
    reason = "apps/router (app.rs) and kufuchs1/pmg24_rust (ncp-sim, ezsp-ncp, ncp-core) name \
              `profile::ApplicationProfile`; a rename belongs to the integration step"
)]
pub trait ApplicationProfile {
    /// Lend the profile's cluster instances to the runtime.
    ///
    /// # Errors
    ///
    /// [`ProfileError::TooManyClusters`] if `clusters` cannot take them all,
    /// [`ProfileError::EndpointMismatch`] if a component serves another
    /// endpoint.
    fn collect_clusters<'clusters>(
        &'clusters mut self,
        clusters: &mut ApplicationClusters<'clusters>,
    ) -> Result<(), ProfileError>;

    /// Install the profile's default reporting configuration.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Reporting`] if the reporting engine refuses one.
    fn configure_default_reporting<M, R>(&self, device: &mut ZigbeeDevice<M, R>) -> Result<(), ProfileError>
    where
        M: MacDriver,
        R: DeviceRole;

    /// Declare the profile's clusters on the endpoint being built.
    fn configure_endpoint(&self, endpoint: EndpointBuilder) -> EndpointBuilder;

    /// The ZCL device ID the endpoint announces.
    fn device_id(&self) -> DeviceId;

    /// The endpoint the profile serves.
    fn endpoint(&self) -> u8;

    /// Exact server cluster IDs this profile expects a remote client to
    /// configure Send-direction reporting for on its endpoint. Interview
    /// completion checks exact membership of this set — see
    /// [`ExpectedReportClusters`] and
    /// [`crate::node::ZigbeeNode::remote_reporting_is_complete`].
    fn expected_report_cluster_ids(&self, out: &mut ExpectedReportClusters);

    /// Number of reportable clusters, derived from
    /// [`expected_report_cluster_ids`](Self::expected_report_cluster_ids).
    #[inline]
    fn expected_report_clusters(&self) -> usize {
        let mut ids = ExpectedReportClusters::new();
        self.expected_report_cluster_ids(&mut ids);
        ids.len()
    }

    /// The application profile ID the endpoint announces.
    fn profile_id(&self) -> u16;
}

/// Endpoint identity plus a typed cluster component.
#[expect(
    clippy::module_name_repetitions,
    reason = "kufuchs1/pmg24_rust (ncp-sim, ezsp-ncp, ncp-core tests) and apps/router's tests name \
              `profile::DeviceProfile`; a rename belongs to the integration step"
)]
pub struct DeviceProfile<C> {
    /// The typed clusters and their policy.
    component:  C,
    /// The ZCL device ID the endpoint announces.
    device_id:  DeviceId,
    /// The endpoint served.
    endpoint:   u8,
    /// The application profile ID the endpoint announces.
    profile_id: u16,
}

impl<C> DeviceProfile<C> {
    /// The component.
    #[must_use = "the component is only borrowed"]
    #[inline]
    pub const fn component(&self) -> &C { &self.component }

    /// The component, mutably.
    #[must_use = "the component is only borrowed"]
    #[inline]
    pub const fn component_mut(&mut self) -> &mut C { &mut self.component }

    /// `component` served on `endpoint` as `device_id` of `profile_id`.
    #[must_use = "the profile is only built"]
    #[inline]
    pub const fn new(endpoint: u8, profile_id: u16, device_id: DeviceId, component: C) -> Self {
        Self { component, device_id, endpoint, profile_id }
    }
}

impl<C> ApplicationProfile for DeviceProfile<C>
where
    C: ProfileComponent,
{
    #[inline]
    fn collect_clusters<'clusters>(
        &'clusters mut self,
        clusters: &mut ApplicationClusters<'clusters>,
    ) -> Result<(), ProfileError> {
        self.component.collect_clusters(self.endpoint, clusters)
    }

    #[inline]
    fn configure_default_reporting<M, R>(&self, device: &mut ZigbeeDevice<M, R>) -> Result<(), ProfileError>
    where
        M: MacDriver,
        R: DeviceRole,
    {
        self.component.configure_default_reporting(self.endpoint, device)
    }

    #[inline]
    fn configure_endpoint(&self, endpoint: EndpointBuilder) -> EndpointBuilder {
        self.component.configure_endpoint(endpoint)
    }

    #[inline]
    fn device_id(&self) -> DeviceId { self.device_id }

    #[inline]
    fn endpoint(&self) -> u8 { self.endpoint }

    #[inline]
    fn expected_report_cluster_ids(&self, out: &mut ExpectedReportClusters) {
        self.component.expected_report_cluster_ids(out);
    }

    #[inline]
    fn expected_report_clusters(&self) -> usize {
        let mut ids = ExpectedReportClusters::new();
        self.expected_report_cluster_ids(&mut ids);
        ids.len()
    }

    #[inline]
    fn profile_id(&self) -> u16 { self.profile_id }
}

#[cfg(test)]
mod tests {
    use super::{
        ApplicationClusters,
        ApplicationProfile as _,
        DeviceProfile,
        DeviceRole,
        EndpointBuilder,
        ExpectedReportClusters,
        MacDriver,
        ProfileComponent,
        ProfileError,
        ZigbeeDevice,
    };
    use crate::remote_reporting::RecordOutcome;
    use zigbee_aps::PROFILE_HOME_AUTOMATION;
    use zigbee_mac::mock::MockMac;
    use zigbee_zcl::{ClusterId, DeviceId};

    /// A component that owns no cluster and expects a remote client to
    /// configure reporting for three clusters.
    struct Reported;

    impl ProfileComponent for Reported {
        fn collect_clusters<'clusters>(
            &'clusters mut self,
            _endpoint: u8,
            _clusters: &mut ApplicationClusters<'clusters>,
        ) -> Result<(), ProfileError> {
            Ok(())
        }

        fn configure_default_reporting<M, R>(
            &self,
            _endpoint: u8,
            _device: &mut ZigbeeDevice<M, R>,
        ) -> Result<(), ProfileError>
        where
            M: MacDriver,
            R: DeviceRole,
        {
            Ok(())
        }

        fn configure_endpoint(&self, endpoint: EndpointBuilder) -> EndpointBuilder { endpoint }

        fn expected_report_cluster_ids(&self, out: &mut ExpectedReportClusters) {
            for id in [ClusterId::TEMPERATURE, ClusterId::HUMIDITY, ClusterId::POWER_CONFIG] {
                assert_eq!(out.push(id.0), Ok(()), "the expected clusters fit");
            }
        }

        fn expected_report_clusters(&self) -> usize {
            let mut ids = ExpectedReportClusters::new();
            self.expected_report_cluster_ids(&mut ids);
            ids.len()
        }
    }

    #[test]
    fn interview_completion_requires_exact_expected_clusters() {
        let profile = DeviceProfile::new(1, PROFILE_HOME_AUTOMATION, DeviceId::TEMPERATURE_SENSOR, Reported);
        let mut expected = ExpectedReportClusters::new();
        profile.expected_report_cluster_ids(&mut expected);
        assert_eq!(expected.as_slice(), &[ClusterId::TEMPERATURE.0, ClusterId::HUMIDITY.0, ClusterId::POWER_CONFIG.0]);
        // The derived count must match the exact-ID set exactly.
        assert_eq!(profile.expected_report_clusters(), expected.len());

        let mut device = ZigbeeDevice::builder(MockMac::new([1, 2, 3, 4, 5, 6, 7, 8])).build();
        let endpoint = profile.endpoint();

        // Only an unrelated Basic cluster configured: not remotely complete.
        assert_eq!(device.remote_reporting.record(endpoint, ClusterId::BASIC.0), RecordOutcome::Added);
        assert_eq!(device.remote_reporting_coverage(endpoint, &expected), 0);
        assert!(!device.remote_reporting_covers(endpoint, &expected));

        // Add two of the three required clusters. Now three distinct clusters
        // are recorded, so a bare `count >= expected_count` check (3 >= 3)
        // would wrongly report the interview complete …
        assert_eq!(device.remote_reporting.record(endpoint, ClusterId::TEMPERATURE.0), RecordOutcome::Added);
        assert_eq!(device.remote_reporting.record(endpoint, ClusterId::HUMIDITY.0), RecordOutcome::Added);
        assert_eq!(device.remote_reporting_cluster_count(endpoint), 3);
        assert_eq!(device.remote_reporting_cluster_count(endpoint), profile.expected_report_clusters());
        assert_eq!(device.remote_reporting_coverage(endpoint, &expected), 2);
        // … but exact membership still fails: POWER_CONFIG was never
        // configured and the unrelated BASIC cluster cannot substitute for it.
        assert!(!device.remote_reporting_covers(endpoint, &expected));

        // Configuring the actually-missing cluster completes the interview.
        assert_eq!(device.remote_reporting.record(endpoint, ClusterId::POWER_CONFIG.0), RecordOutcome::Added);
        assert_eq!(device.remote_reporting_coverage(endpoint, &expected), expected.len());
        assert!(device.remote_reporting_covers(endpoint, &expected));
    }
}
