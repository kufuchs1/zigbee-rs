//! Home Automation range-extender profile.

use super::{ApplicationClusters, ExpectedReportClusters, ProfileComponent, ProfileError};
use crate::{ZigbeeDevice, builder::EndpointBuilder, role::DeviceRole};
use zigbee_mac::MacDriver;
use zigbee_zcl::ClusterId;

/// Stateless Basic + Identify profile for an always-on Zigbee router.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::exhaustive_structs,
    reason = "kufuchs1/pmg24_rust (ncp-sim, ezsp-ncp, ncp-core tests) builds the profile from the unit struct; \
              `#[non_exhaustive]` belongs to the integration step"
)]
pub struct RangeExtender;

impl ProfileComponent for RangeExtender {
    #[inline]
    fn collect_clusters<'clusters>(
        &'clusters mut self,
        _endpoint: u8,
        _clusters: &mut ApplicationClusters<'clusters>,
    ) -> Result<(), ProfileError> {
        Ok(())
    }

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

    #[inline]
    fn configure_endpoint(&self, endpoint: EndpointBuilder) -> EndpointBuilder {
        endpoint.cluster_server(ClusterId::BASIC).cluster_server(ClusterId::IDENTIFY)
    }

    #[inline]
    fn expected_report_cluster_ids(&self, _out: &mut ExpectedReportClusters) {}

    #[inline]
    fn expected_report_clusters(&self) -> usize {
        let mut ids = ExpectedReportClusters::new();
        self.expected_report_cluster_ids(&mut ids);
        ids.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{RangeExtender, ZigbeeDevice};
    use crate::profile::{ApplicationProfile as _, DeviceProfile};
    use zigbee_aps::PROFILE_HOME_AUTOMATION;
    use zigbee_mac::mock::MockMac;
    use zigbee_zcl::DeviceId;

    #[test]
    fn profile_declares_only_basic_and_identify() {
        let profile = DeviceProfile::new(1, PROFILE_HOME_AUTOMATION, DeviceId::RANGE_EXTENDER, RangeExtender);
        let device = ZigbeeDevice::builder(MockMac::new([1, 2, 3, 4, 5, 6, 7, 8]))
            .endpoint(profile.endpoint(), profile.profile_id(), profile.device_id(), |endpoint| {
                profile.configure_endpoint(endpoint)
            })
            .build();
        let descriptor = assert_some!(device.bdb().zdo().find_endpoint(1));

        assert_eq!(descriptor.input_clusters.as_slice(), &[0x0000, 0x0003]);
        assert!(descriptor.output_clusters.is_empty());
    }
}
