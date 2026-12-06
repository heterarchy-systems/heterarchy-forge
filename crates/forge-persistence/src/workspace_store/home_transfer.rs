//! Live-Workspace facade for the distinct Home source journal.
use super::{WorkspaceStore, WorkspaceStoreError};
use crate::{
    HomeTransferSourceOutcome, HomeTransferSourceRecord, HomeTransferStoreError,
    workspace_home_transfers,
};
use forge_domain::{
    ForgeBackendId, HomeTransferSourceAction, HomeTransferSourceGrant, HomeTransferSourceRequest,
    OrchestrationIssuerId, TimestampMillis,
};
use uuid::Uuid;

impl WorkspaceStore {
    /// Authenticate the configured service before calling. Source time is sampled
    /// inside the write transaction after capture, not before lock acquisition.
    pub fn prepare_home_transfer_source<C>(
        &mut self,
        request: &HomeTransferSourceRequest,
        grant: HomeTransferSourceGrant,
        issuer: OrchestrationIssuerId,
        backend: ForgeBackendId,
        destination: Uuid,
        sample_clock: C,
    ) -> Result<HomeTransferSourceOutcome, WorkspaceStoreError>
    where
        C: FnOnce() -> Result<TimestampMillis, HomeTransferStoreError>,
    {
        self.apply_home_transfer_source(
            request,
            HomeTransferSourceAction::Prepare,
            grant,
            issuer,
            backend,
            destination,
            sample_clock,
        )
    }

    /// Absent -> immutable `AbortedUnstarted`. Existing Prepared is returned
    /// unchanged; this operation never releases a source fence.
    pub fn abort_unstarted_home_transfer_source<C>(
        &mut self,
        request: &HomeTransferSourceRequest,
        grant: HomeTransferSourceGrant,
        issuer: OrchestrationIssuerId,
        backend: ForgeBackendId,
        destination: Uuid,
        sample_clock: C,
    ) -> Result<HomeTransferSourceOutcome, WorkspaceStoreError>
    where
        C: FnOnce() -> Result<TimestampMillis, HomeTransferStoreError>,
    {
        self.apply_home_transfer_source(
            request,
            HomeTransferSourceAction::AbortUnstarted,
            grant,
            issuer,
            backend,
            destination,
            sample_clock,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit service scope and action at one owner"
    )]
    fn apply_home_transfer_source<C>(
        &mut self,
        request: &HomeTransferSourceRequest,
        action: HomeTransferSourceAction,
        grant: HomeTransferSourceGrant,
        issuer: OrchestrationIssuerId,
        backend: ForgeBackendId,
        destination: Uuid,
        sample_clock: C,
    ) -> Result<HomeTransferSourceOutcome, WorkspaceStoreError>
    where
        C: FnOnce() -> Result<TimestampMillis, HomeTransferStoreError>,
    {
        self.ensure_live_binding()?;
        let preparation_id = request.witness().preparation_id();
        let outcome = workspace_home_transfers::apply(
            &mut self.connection,
            request,
            action,
            grant,
            issuer,
            backend,
            destination,
            sample_clock,
        )?;
        self.ensure_live_binding()
            .and_then(|()| self.capture_sidecar_identities())
            .and_then(|()| self.ensure_live_binding())
            .map_err(|source| WorkspaceStoreError::HomeTransferReadbackRequired {
                preparation_id,
                source: Box::new(source),
            })?;
        Ok(outcome)
    }

    /// Exact immutable history under the original authenticated service scope.
    /// None is not proof that a concurrently submitted Prepare cannot commit.
    pub fn get_home_transfer_source(
        &self,
        preparation_id: Uuid,
        issuer: OrchestrationIssuerId,
        backend: ForgeBackendId,
        destination: Uuid,
    ) -> Result<Option<HomeTransferSourceRecord>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_home_transfers::get(&self.connection, preparation_id)?;
        if result.as_ref().is_some_and(|record| {
            record.issuer() != issuer
                || record.request().scope().backend_id() != backend
                || record.request().scope().destination_id() != destination
        }) {
            return Err(
                HomeTransferStoreError::Conflict("configured history service scope").into(),
            );
        }
        self.ensure_live_binding()?;
        Ok(result)
    }
}
