//! Composition wrapper for a device, durable security store, and profile.
//!
//! The asynchronous entry points return the device's own future, or an
//! `async move` block over the three borrowed parts, rather than being
//! `async fn`s over `&mut self`: the future then holds the parts it uses and
//! is `Send` exactly when they are. The deferred-reset ticks stay `async fn`s:
//! apps/router (app.rs) expects their futures to be `!Send`.

use crate::{
    ZigbeeDevice,
    binding_persistence,
    event_loop::{StackEvent, StartError, TickResult},
    profile::{self, ApplicationClusters, ExpectedReportClusters},
    role::{self, EndDevice},
    security_store::{
        self,
        DeniedDevice,
        DepartedKey,
        PersistentReplayCounter,
        PersistentSecurityState,
        ReplayCounterTombstone,
        SecurityStateStore,
    },
};
use core::future::Future;
#[cfg(not(feature = "router"))]
use core::future::ready;
use zigbee_mac::{MacDriver, McpsDataIndication};
#[cfg(feature = "router")]
use zigbee_nwk::nlde::NwkLifecyclePersistence;

/// Why a [`Node`] operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The durable security store failed.
    Persistence(security_store::Error),
    /// The application profile could not provide its clusters.
    Profile(profile::Error),
}

impl From<profile::Error> for Error {
    #[inline]
    fn from(error: profile::Error) -> Self { Self::Profile(error) }
}

impl From<security_store::Error> for Error {
    #[inline]
    fn from(error: security_store::Error) -> Self { Self::Persistence(error) }
}

/// Owns the three objects every persistent Zigbee application needs.
///
/// Generic over the device's logical [`role::Device`] `R` (defaulting to
/// [`EndDevice`] so existing `Node<'_, M, S, P>` source is unchanged), so
/// a router product can compose a `ZigbeeDevice<M, Router>` without a bespoke
/// wrapper.
pub struct Node<'node, M, S, P, R = EndDevice>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    R: role::Device,
{
    /// The Zigbee device the node drives.
    device:         &'node mut ZigbeeDevice<M, R>,
    /// The application profile that provides the endpoint's clusters.
    profile:        &'node mut P,
    /// The durable security state and replay-counter journal.
    security_store: &'node mut S,
}

impl<'node, M, S, P, R> Node<'node, M, S, P, R>
where
    M: MacDriver,
    S: SecurityStateStore,
    P: profile::Application,
    R: role::Device,
{
    /// Persist the security state if it changed since the last checkpoint.
    ///
    /// Returns whether a record was written.
    ///
    /// # Errors
    ///
    /// The security store's error if the record cannot be written.
    #[inline]
    pub fn checkpoint_security(&mut self) -> Result<bool, security_store::Error> {
        self.device.refresh_security_state(&mut *self.security_store)
    }

    /// Durably keep the Trust Center's deny-list entry `denied` in the
    /// journal (`SecurityStateStore::commit_denied_device`).
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the journal cannot be updated.
    #[inline]
    pub fn commit_denied_device(&mut self, denied: DeniedDevice) -> Result<(), Error> {
        self.security_store.commit_denied_device(denied).map_err(Error::Persistence)
    }

    /// Durably keep the Trust Center's departure marker `departed` in the
    /// journal (`SecurityStateStore::commit_departed_key`).
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the journal cannot be updated.
    #[inline]
    pub fn commit_departed_key(&mut self, departed: DepartedKey) -> Result<(), Error> {
        self.security_store.commit_departed_key(departed).map_err(Error::Persistence)
    }

    /// Commit the replay floor of a newly installed application link key,
    /// then release the device's pending key-persistence work.
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the replay counter cannot be committed;
    /// the device's pending work is then left in place.
    #[inline]
    pub fn complete_application_key_persistence(&mut self) -> impl Future<Output = Result<(), Error>> {
        let device = &mut *self.device;
        let security_store = &mut *self.security_store;
        async move {
            if let Some(replay) = device.pending_application_key_replay() {
                security_store
                    .commit_replay_counter(PersistentReplayCounter::Aps(replay))
                    .map_err(Error::Persistence)?;
            }
            device.complete_application_key_persistence().await;
            Ok(())
        }
    }

    /// Release a prepared binding response after the composition has saved
    /// the APS-table snapshot. Both replay floors and the ACK are ordered
    /// by the runtime's bounded binding transaction.
    ///
    /// # Errors
    ///
    /// As [`ZigbeeDevice::complete_binding_persistence`].
    #[inline]
    pub fn complete_binding_persistence(&mut self) -> impl Future<Output = Result<(), binding_persistence::Error>> {
        self.device.complete_binding_persistence(&mut *self.security_store)
    }

    /// Release a child's NWK lifecycle step once the composition has saved
    /// the child-state snapshot (router builds; a no-op otherwise).
    ///
    /// # Errors
    ///
    /// None at present: the NWK replay floor is RAM-only. The `Result` keeps
    /// the signature of the other persistence steps.
    #[inline]
    pub fn complete_child_nwk_lifecycle_persistence(&mut self) -> impl Future<Output = Result<(), Error>> {
        core::cfg_select! {
            feature = "router" => {
                let device = &mut *self.device;
                async move {
                    let Some((_, kind)) = device.pending_nwk_lifecycle_replay() else {
                        return Ok(());
                    };
                    if kind != NwkLifecyclePersistence::ChildState {
                        return Ok(());
                    }
                    // The child-state snapshot is the durable part; the NWK
                    // floor is RAM-only.
                    device.bdb_mut().zdo_mut().nwk_mut().complete_lifecycle_persistence().await;
                    Ok(())
                }
            },
            _ => ready(Ok(())),
        }
    }

    /// Commit the replay floor of an accepted APS security indication, then
    /// release the device's pending indication work (router builds; a no-op
    /// otherwise).
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the replay counter cannot be committed;
    /// the device's pending work is then left in place.
    #[inline]
    pub fn complete_security_indication_persistence(&mut self) -> impl Future<Output = Result<(), Error>> {
        core::cfg_select! {
            feature = "router" => {
                let device = &mut *self.device;
                let security_store = &mut *self.security_store;
                async move {
                    if let Some(replay) = device.pending_security_indication_replay() {
                        security_store
                            .commit_replay_counter(PersistentReplayCounter::Aps(replay))
                            .map_err(Error::Persistence)?;
                    }
                    device.complete_security_indication_persistence().await;
                    Ok(())
                }
            },
            _ => ready(Ok(())),
        }
    }

    /// Install the profile's default attribute reporting on the device.
    ///
    /// # Errors
    ///
    /// The profile's error if the reporting configuration is rejected.
    #[inline]
    pub fn configure_default_reporting(&mut self) -> Result<(), profile::Error> {
        self.profile.configure_default_reporting(self.device)
    }

    /// The Zigbee device.
    #[must_use = "the device is only borrowed"]
    #[inline]
    pub const fn device(&self) -> &ZigbeeDevice<M, R> { self.device }

    /// Disjoint mutable access to the device and the profile.
    ///
    /// `device_mut()` and `profile_mut()` each reborrow the whole `self`, so
    /// a caller that needs both at once (for example, application code that
    /// hands an OTA transport helper both the device and the profile's OTA
    /// backend in the same call) cannot call them in the same expression.
    /// This splits the two fields explicitly instead.
    #[inline]
    pub const fn device_and_profile_mut(&mut self) -> (&mut ZigbeeDevice<M, R>, &mut P) { (self.device, self.profile) }

    /// Disjoint mutable access for lifecycle components that must commit an
    /// external key store and the security replay journal in one ordered
    /// transaction.
    #[inline]
    pub const fn device_and_security_store_mut(&mut self) -> (&mut ZigbeeDevice<M, R>, &mut S) {
        (self.device, self.security_store)
    }

    /// The Zigbee device, mutably.
    #[inline]
    pub const fn device_mut(&mut self) -> &mut ZigbeeDevice<M, R> { self.device }

    /// Number of reportable clusters this profile expects a remote client to
    /// configure during its interview.
    ///
    /// Forwarded from the profile so an application can compare it against
    /// [`remote_reporting_cluster_count`](Self::remote_reporting_cluster_count)
    /// without importing
    /// [`profile::Application`].
    #[must_use = "the count is only queried"]
    #[inline]
    pub fn expected_report_clusters(&self) -> usize { self.profile.expected_report_clusters() }

    /// Leave the network and erase the commissioned state, the durable
    /// security journal included.
    ///
    /// # Errors
    ///
    /// As [`ZigbeeDevice::factory_reset_with_security_store`].
    #[inline]
    pub fn factory_reset(&mut self) -> impl Future<Output = Result<(), StartError>> {
        self.device.factory_reset_with_security_store(&mut *self.security_store)
    }

    /// Whether a remote client fully configured reporting for `cluster_id` on
    /// this profile's endpoint.
    #[must_use = "the coverage is only queried"]
    #[inline]
    pub fn is_cluster_remotely_configured(&self, cluster_id: u16) -> bool {
        self.device.is_cluster_remotely_configured(self.profile.endpoint(), cluster_id)
    }

    /// The persisted security state, if the store holds one.
    ///
    /// # Errors
    ///
    /// The security store's error if the record cannot be read or decoded.
    #[inline]
    pub fn load_security_state(&mut self) -> Result<Option<PersistentSecurityState>, security_store::Error> {
        self.security_store.load()
    }

    /// [`Self::factory_reset`] without transmitting the NWK Leave (see
    /// [`ZigbeeDevice::local_factory_reset_with_security_store`]).
    ///
    /// # Errors
    ///
    /// As [`ZigbeeDevice::local_factory_reset_with_security_store`].
    #[inline]
    pub fn local_factory_reset(&mut self) -> impl Future<Output = Result<(), StartError>> {
        self.device.local_factory_reset_with_security_store(&mut *self.security_store)
    }

    /// Compose a node from its device, security store and profile.
    #[inline]
    pub const fn new(
        device: &'node mut ZigbeeDevice<M, R>,
        security_store: &'node mut S,
        profile: &'node mut P,
    ) -> Self {
        Self { device, profile, security_store }
    }

    /// Process one received frame with the profile's clusters.
    ///
    /// # Errors
    ///
    /// [`Error::Profile`] if the profile cannot provide its clusters,
    /// [`Error::Persistence`] if the security store fails.
    #[inline]
    pub fn process_incoming(
        &mut self,
        indication: &McpsDataIndication,
    ) -> impl Future<Output = Result<Option<StackEvent>, Error>> {
        let device = &mut *self.device;
        let security_store = &mut *self.security_store;
        let profile = &mut *self.profile;
        async move {
            let mut clusters = ApplicationClusters::new();
            profile.collect_clusters(&mut clusters)?;
            device
                .process_incoming_with_security_store(indication, clusters.as_mut_slice(), security_store)
                .await
                .map_err(Error::Persistence)
        }
    }

    /// Process one frame while deferring application-owned cross-journal
    /// Leave/factory-reset cleanup to the composition root.
    ///
    /// The runtime still commits an accepted management Leave before releasing
    /// its ACK and response.
    ///
    /// # Errors
    ///
    /// As [`Self::process_incoming`].
    #[inline]
    pub fn process_incoming_deferred_reset(
        &mut self,
        indication: &McpsDataIndication,
    ) -> impl Future<Output = Result<Option<StackEvent>, Error>> {
        let device = &mut *self.device;
        let security_store = &mut *self.security_store;
        let profile = &mut *self.profile;
        async move {
            let mut clusters = ApplicationClusters::new();
            profile.collect_clusters(&mut clusters)?;
            device
                .process_incoming_with_security_store_deferred_reset(
                    indication,
                    clusters.as_mut_slice(),
                    security_store,
                )
                .await
                .map_err(Error::Persistence)
        }
    }

    /// The application profile.
    #[must_use = "the profile is only borrowed"]
    #[inline]
    pub const fn profile(&self) -> &P { self.profile }

    /// The application profile, mutably.
    #[inline]
    pub const fn profile_mut(&mut self) -> &mut P { self.profile }

    /// Number of this profile's expected reportable clusters a remote ZCL
    /// client has fully configured on the profile endpoint.
    ///
    /// Unrelated clusters retained by the generic remote-reporting state do not
    /// inflate this profile progress count. Counts only completed outbound
    /// Configure Reporting commands — never the defaults installed by
    /// [`configure_default_reporting`](Self::configure_default_reporting).
    #[must_use = "the count is only queried"]
    #[inline]
    pub fn remote_reporting_cluster_count(&self) -> usize {
        let mut expected = ExpectedReportClusters::new();
        self.profile.expected_report_cluster_ids(&mut expected);
        self.device.remote_reporting_coverage(self.profile.endpoint(), &expected)
    }

    /// Whether a remote client has configured reporting for *exactly* the
    /// set of clusters this profile expects during its interview.
    ///
    /// This checks exact membership of
    /// [`profile::Application::expected_report_cluster_ids`]
    /// against the remote-reporting record, not a bare count: a coordinator
    /// that configured an unrelated cluster (or fewer than every required one)
    /// cannot satisfy completion, and a missing required cluster cannot be
    /// substituted by an unexpected one.
    ///
    /// This replaced the old `reporting_is_configured`, which counted the
    /// [`reporting::Engine`](zigbee_zcl::foundation::reporting::Engine)
    /// and therefore returned `true` for a device that had only configured
    /// its own defaults (including via an interview-timeout fallback).
    #[must_use = "the coverage is only queried"]
    #[inline]
    pub fn remote_reporting_is_complete(&self) -> bool {
        let mut expected = ExpectedReportClusters::new();
        self.profile.expected_report_cluster_ids(&mut expected);
        self.device.remote_reporting_covers(self.profile.endpoint(), &expected)
    }

    /// Forget the remote interview record for a new commissioning/rejoin
    /// lifecycle.
    #[inline]
    pub fn reset_remote_reporting(&mut self) { self.device.reset_remote_reporting(); }

    /// Restore the incoming replay counters from the security store.
    ///
    /// Returns the number of counters restored.
    ///
    /// # Errors
    ///
    /// The security store's error if the journal cannot be read.
    #[inline]
    pub fn restore_replay_state(&mut self) -> Result<usize, security_store::Error> {
        self.device.restore_incoming_replay_state(&mut *self.security_store)
    }

    /// Drop every deny-list entry `retain` rejects from the journal; the
    /// number removed.
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the journal cannot be updated.
    #[inline]
    pub fn retain_denied_devices(&mut self, retain: &dyn Fn(DeniedDevice) -> bool) -> Result<usize, Error> {
        self.security_store.retain_denied_devices(retain).map_err(Error::Persistence)
    }

    /// Drop every departure marker `retain` rejects from the journal; the
    /// number removed.
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the journal cannot be updated.
    #[inline]
    pub fn retain_departed_keys(&mut self, retain: &dyn Fn(DepartedKey) -> bool) -> Result<usize, Error> {
        self.security_store.retain_departed_keys(retain).map_err(Error::Persistence)
    }

    /// Recover the parent relationship of a commissioned device.
    ///
    /// Attempts the R22 secured rejoin first. On a centralized network a
    /// failed secured exchange falls back to an unsecured Trust Center rejoin
    /// (the same policy the runtime's own retry uses), so a device whose
    /// network key rotated while it was away can still recover. Distributed
    /// and self-formed networks keep the secured attempt only.
    ///
    /// # Errors
    ///
    /// As [`ZigbeeDevice::secure_rejoin_with_fallback_with_security_store`].
    #[inline]
    pub fn secure_rejoin(&mut self) -> impl Future<Output = Result<u16, StartError>> {
        self.device.secure_rejoin_with_fallback_with_security_store(&mut *self.security_store)
    }

    /// Resume the committed network, or commission a new one.
    ///
    /// Router (and test) builds take the device-type-aware startup, which
    /// forms a network as a coordinator; other builds take Network Steering
    /// only.
    ///
    /// # Errors
    ///
    /// As [`ZigbeeDevice::start_or_resume_with_security_store`] or
    /// [`ZigbeeDevice::start_or_resume_steering_with_security_store`].
    #[inline]
    pub fn start_or_resume(&mut self) -> impl Future<Output = Result<u16, StartError>> {
        core::cfg_select! {
            any(feature = "router", test) => self.device.start_or_resume_with_security_store(&mut *self.security_store),
            _ => self.device.start_or_resume_steering_with_security_store(&mut *self.security_store),
        }
    }

    /// Resume or freshly form a coordinator PAN.
    ///
    /// Available only on the parent-capable runtime role; the method still
    /// rejects a [`Router`](crate::role::Router) configured as an ordinary
    /// router before touching coordinator startup state.
    ///
    /// # Errors
    ///
    /// As [`ZigbeeDevice::start_or_resume_coordinator_with_security_store`].
    #[cfg(any(feature = "router", test))]
    #[inline]
    pub fn start_or_resume_coordinator(&mut self) -> impl Future<Output = Result<u16, StartError>>
    where
        R: role::Parenting,
    {
        self.device.start_or_resume_coordinator_with_security_store(&mut *self.security_store)
    }

    /// Resume or freshly form a distributed-security PAN as a router.
    ///
    /// # Errors
    ///
    /// As [`ZigbeeDevice::start_or_resume_distributed_network_with_security_store`].
    #[cfg(any(feature = "router", test))]
    #[inline]
    pub fn start_or_resume_distributed_network(&mut self) -> impl Future<Output = Result<u16, StartError>>
    where
        R: role::Parenting,
    {
        self.device.start_or_resume_distributed_network_with_security_store(&mut *self.security_store)
    }

    /// Resume or freshly join a non-coordinator network through Network
    /// Steering only.
    ///
    /// Router and relay application frontends use this method instead of the
    /// legacy device-type-aware startup future so coordinator formation cannot
    /// become part of their async state machine.
    ///
    /// # Errors
    ///
    /// As [`ZigbeeDevice::start_or_resume_steering_with_security_store`].
    #[inline]
    pub fn start_or_resume_steering(&mut self) -> impl Future<Output = Result<u16, StartError>> {
        self.device.start_or_resume_steering_with_security_store(&mut *self.security_store)
    }

    /// Run one tick of the device with the profile's clusters.
    ///
    /// # Errors
    ///
    /// [`Error::Profile`] if the profile cannot provide its clusters,
    /// [`Error::Persistence`] if the security store fails.
    #[inline]
    pub fn tick(&mut self, elapsed_secs: u16) -> impl Future<Output = Result<TickResult, Error>> {
        let device = &mut *self.device;
        let security_store = &mut *self.security_store;
        let profile = &mut *self.profile;
        async move {
            let mut clusters = ApplicationClusters::new();
            profile.collect_clusters(&mut clusters)?;
            device
                .tick_with_security_store(elapsed_secs, clusters.as_mut_slice(), security_store)
                .await
                .map_err(Error::Persistence)
        }
    }

    /// Tick a coordinator with a formation-only pending-action path.
    ///
    /// # Errors
    ///
    /// As [`Self::tick`].
    #[cfg(any(feature = "router", test))]
    #[inline]
    pub fn tick_coordinator(&mut self, elapsed_secs: u16) -> impl Future<Output = Result<TickResult, Error>>
    where
        R: role::Parenting,
    {
        let device = &mut *self.device;
        let security_store = &mut *self.security_store;
        let profile = &mut *self.profile;
        async move {
            let mut clusters = ApplicationClusters::new();
            profile.collect_clusters(&mut clusters)?;
            device
                .tick_with_coordinator_security_store(elapsed_secs, clusters.as_mut_slice(), security_store)
                .await
                .map_err(Error::Persistence)
        }
    }

    /// Coordinator tick that leaves a requested durable reset for the
    /// application composition root to commit.
    ///
    /// # Errors
    ///
    /// As [`Self::tick`].
    #[cfg(any(feature = "router", test))]
    #[inline]
    pub async fn tick_coordinator_deferred_reset(&mut self, elapsed_secs: u16) -> Result<TickResult, Error>
    where
        R: role::Parenting,
    {
        let mut clusters = ApplicationClusters::new();
        self.profile.collect_clusters(&mut clusters)?;
        self.device
            .tick_with_coordinator_security_store_deferred_reset(
                elapsed_secs,
                clusters.as_mut_slice(),
                &mut *self.security_store,
            )
            .await
            .map_err(Error::Persistence)
    }

    /// Tick a distributed-network owner with a formation-only pending-action
    /// path.
    ///
    /// # Errors
    ///
    /// As [`Self::tick`].
    #[cfg(any(feature = "router", test))]
    #[inline]
    pub async fn tick_distributed_deferred_reset(&mut self, elapsed_secs: u16) -> Result<TickResult, Error>
    where
        R: role::Parenting,
    {
        let mut clusters = ApplicationClusters::new();
        self.profile.collect_clusters(&mut clusters)?;
        self.device
            .tick_with_distributed_security_store_deferred_reset(
                elapsed_secs,
                clusters.as_mut_slice(),
                &mut *self.security_store,
            )
            .await
            .map_err(Error::Persistence)
    }

    /// Tick a non-coordinator node with a steering-only pending-action path.
    ///
    /// # Errors
    ///
    /// As [`Self::tick`].
    #[inline]
    pub fn tick_steering(&mut self, elapsed_secs: u16) -> impl Future<Output = Result<TickResult, Error>> {
        let device = &mut *self.device;
        let security_store = &mut *self.security_store;
        let profile = &mut *self.profile;
        async move {
            let mut clusters = ApplicationClusters::new();
            profile.collect_clusters(&mut clusters)?;
            device
                .tick_with_steering_security_store(elapsed_secs, clusters.as_mut_slice(), security_store)
                .await
                .map_err(Error::Persistence)
        }
    }

    /// Steering-only tick that leaves a requested durable reset for the
    /// application composition root to commit.
    ///
    /// # Errors
    ///
    /// As [`Self::tick`].
    #[inline]
    pub async fn tick_steering_deferred_reset(&mut self, elapsed_secs: u16) -> Result<TickResult, Error> {
        let mut clusters = ApplicationClusters::new();
        self.profile.collect_clusters(&mut clusters)?;
        await_in_place!(self.device.tick_with_steering_security_store_deferred_reset(
            elapsed_secs,
            clusters.as_mut_slice(),
            &mut *self.security_store,
        ))
        .map_err(Error::Persistence)
    }

    /// Tombstone the replay counters `tombstone` selects in the journal.
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the journal cannot be updated.
    #[inline]
    pub fn tombstone_replay_counters(&mut self, tombstone: ReplayCounterTombstone) -> Result<(), Error> {
        self.security_store.tombstone_replay_counters(tombstone).map_err(Error::Persistence)
    }

    /// Tombstone the replay counters of retired application link keys.
    ///
    /// Returns the number of counters removed.
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the journal cannot be updated.
    #[inline]
    pub fn tombstone_retired_application_link_key_replay_counters(&mut self) -> Result<usize, Error> {
        self.device
            .tombstone_retired_application_link_key_replay_counters(&mut *self.security_store)
            .map_err(Error::Persistence)
    }

    /// Tombstone the replay counters of retired global APS keys.
    ///
    /// Returns the number of counters removed.
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the journal cannot be updated.
    #[inline]
    pub fn tombstone_retired_global_aps_key_replay_counters(&mut self) -> Result<usize, Error> {
        self.device
            .tombstone_retired_global_aps_key_replay_counters(&mut *self.security_store)
            .map_err(Error::Persistence)
    }

    /// Tombstone the replay counters of retired network keys.
    ///
    /// Returns the number of counters removed.
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the journal cannot be updated.
    #[inline]
    pub fn tombstone_retired_network_key_replay_counters(&mut self) -> Result<usize, Error> {
        self.device.tombstone_retired_network_key_replay_counters(&mut *self.security_store).map_err(Error::Persistence)
    }

    /// Tombstone the replay counters of retired Trust Center link keys.
    ///
    /// Returns the number of counters removed.
    ///
    /// # Errors
    ///
    /// [`Error::Persistence`] if the journal cannot be updated.
    #[inline]
    pub fn tombstone_retired_trust_center_link_key_replay_counters(&mut self) -> Result<usize, Error> {
        self.device
            .tombstone_retired_trust_center_link_key_replay_counters(&mut *self.security_store)
            .map_err(Error::Persistence)
    }

    /// Perform an unsecured Trust Center rejoin without a preceding secured
    /// attempt (centralized networks only); see
    /// [`ZigbeeDevice::trust_center_rejoin_only_with_security_store`].
    ///
    /// # Errors
    ///
    /// As [`ZigbeeDevice::trust_center_rejoin_only_with_security_store`].
    #[inline]
    pub fn trust_center_rejoin(&mut self) -> impl Future<Output = Result<u16, StartError>> {
        self.device.trust_center_rejoin_only_with_security_store(&mut *self.security_store)
    }
}
