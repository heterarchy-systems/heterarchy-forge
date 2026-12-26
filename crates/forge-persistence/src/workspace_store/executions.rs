use super::{
    ExecutionId, ExecutionOutputCursor, RegisteredExecution, WorkspaceStore, WorkspaceStoreError,
    workspace_executions,
};

impl WorkspaceStore {
    /// Read one durable execution record by stable identity.
    pub fn get_execution(
        &self,
        id: ExecutionId,
    ) -> Result<Option<RegisteredExecution>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::get_execution(&self.connection, id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn execution_evidence_read(
        &self,
        selection: forge_domain::ExecutionObservationSelection,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
    ) -> Result<crate::ExecutionEvidenceRead, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::observation_read(
            &self.connection,
            self.workspace()?.id(),
            selection,
            id,
            cursor,
            max_bytes,
            max_events,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }
}
