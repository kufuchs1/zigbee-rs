//! Bounded completion of a ZDO binding mutation owned by an external APS store.

use crate::{
    ZigbeeDevice,
    role::DeviceRole,
    security_store::{PersistentReplayCounter, SecurityStateStore, SecurityStoreError},
};
use zigbee_aps::{
    ApsStatus,
    frames::{ApsFrameType, ApsHeader},
};
use zigbee_mac::MacDriver;
use zigbee_zdo::{BIND_REQ, UNBIND_REQ, ZdoError, handler::PreparedBindingResponse};

/// Why [`ZigbeeDevice::complete_binding_persistence`] could not complete the
/// pending Bind/Unbind transaction. The transaction stays pending; retrying
/// never reapplies the binding mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the router application names `binding_persistence::BindingPersistenceError`; the rename belongs to the \
              integration step"
)]
pub enum BindingPersistenceError {
    /// Sending the pending APS acknowledgement failed.
    Acknowledgement(ApsStatus),
    /// Sending the prepared ZDO Bind/Unbind response failed.
    Response(ZdoError),
    /// Committing the security state failed.
    Security(SecurityStoreError),
    /// The live APS tables differ from the last stored snapshot: store the
    /// APS-table snapshot first.
    SnapshotRequired,
}

impl From<SecurityStoreError> for BindingPersistenceError {
    #[inline]
    fn from(error: SecurityStoreError) -> Self { Self::Security(error) }
}

/// The single Bind/Unbind transaction a store-backed receive keeps until the
/// APS-table store and the security journal have committed.
#[derive(Default)]
pub(crate) struct BindingPersistence {
    /// The composition owns a durable APS-table store
    /// ([`ZigbeeDevice::set_binding_persistence_enabled`]).
    pub enabled:  bool,
    /// The prepared ZDO response held back until the commit.
    pub response: Option<PreparedBindingResponse>,
}

impl<M: MacDriver, R: DeviceRole> ZigbeeDevice<M, R> {
    /// Whether a prepared Bind/Unbind response waits for
    /// [`Self::complete_binding_persistence`].
    #[inline]
    #[must_use = "the transaction state is only queried"]
    pub const fn binding_persistence_pending(&self) -> bool { self.binding_persistence.response.is_some() }

    /// Complete after successfully saving the APS-table snapshot. No new
    /// receive may overwrite this single transaction before completion.
    ///
    /// Replay floors precede the ACK, which precedes the ZDO response. The
    /// prepared response and any unsent ACK remain owned across errors or
    /// cancellation; retry never reapplies the binding mutation.
    ///
    /// # Errors
    ///
    /// [`BindingPersistenceError::SnapshotRequired`] while the live APS tables
    /// are not stored yet, [`BindingPersistenceError::Security`] when the
    /// security state cannot be committed, and
    /// [`BindingPersistenceError::Acknowledgement`] or
    /// [`BindingPersistenceError::Response`] when sending the APS
    /// acknowledgement or the ZDO response fails.
    #[inline]
    pub async fn complete_binding_persistence<S>(&mut self, store: &mut S) -> Result<(), BindingPersistenceError>
    where
        S: SecurityStateStore,
    {
        let Some(response) = self.binding_persistence.response else {
            return Ok(());
        };
        if self.aps_tables_dirty() {
            return Err(BindingPersistenceError::SnapshotRequired);
        }
        self.refresh_security_state(store)?;
        if let Some(replay) = self.bdb.zdo().aps().pending_data_replay() {
            store.commit_replay_counter(PersistentReplayCounter::Aps(replay))?;
        }
        self.bdb.zdo_mut().aps_mut().complete_data_persistence();
        self.bdb.zdo_mut().aps_mut().complete_network_key_persistence();
        self.bdb.zdo_mut().nwk_mut().complete_lifecycle_persistence().await;
        self.bdb.zdo_mut().aps_mut().send_pending_aps_ack().await.map_err(BindingPersistenceError::Acknowledgement)?;
        self.bdb
            .zdo_mut()
            .send_prepared_binding_response(&response)
            .await
            .map_err(BindingPersistenceError::Response)?;
        self.binding_persistence.response = None;
        Ok(())
    }

    /// Select only when the composition owns a durable APS-table store.
    /// Store-backed receive then retains one prepared Bind/Unbind response
    /// until that store and the security journal have committed. Compositions
    /// without this opt-in retain their existing volatile behavior.
    #[inline]
    pub const fn set_binding_persistence_enabled(&mut self, enabled: bool) {
        self.binding_persistence.enabled = enabled;
    }
}

/// Whether the APS frame `payload` is a ZDO Bind or Unbind request.
pub(crate) fn is_binding_request(payload: &[u8]) -> bool {
    ApsHeader::parse(payload).is_some_and(|(header, _)| {
        header.frame_control.frame_type() == u8::from(ApsFrameType::Data)
            && header.dst_endpoint == Some(0)
            && matches!(header.cluster_id, Some(BIND_REQ | UNBIND_REQ))
    })
}

#[cfg(test)]
mod tests {
    use super::BindingPersistence;
    use core::mem::size_of;
    use zigbee_aps::security::ApsReplayCounter;
    use zigbee_zdo::handler::PreparedBindingResponse;

    #[test]
    fn binding_transaction_metadata_stays_bounded() {
        let response = size_of::<PreparedBindingResponse>();
        let runtime = size_of::<BindingPersistence>();
        let aps = size_of::<Option<ApsReplayCounter>>();
        assert_eq!(response, 6, "prepared binding response is {response} bytes");
        assert!(runtime <= 12, "runtime binding metadata is {runtime} bytes");
        assert!(aps <= 32, "APS replay counter is {aps} bytes");
    }
}
