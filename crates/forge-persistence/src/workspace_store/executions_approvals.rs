use super::{
    ActivityId, ApprovalDecision, ApprovalExecutionGrantReadback, ApprovalRequestId,
    ApprovalRevision, AuthorizedExecutionRead, AutoApprovalScope, AutoApprovalScopeId,
    BeginExecution, CompleteExecution, ExecutionAgentProvenance, ExecutionAuthorizationRequest,
    ExecutionGrant, ExecutionGrantId, ExecutionGrantRevision, ExecutionId, ExecutionListLimit,
    ExecutionOutputCursor, ExecutionOutputEvent, ExecutionOutputRead, FailExecution,
    GoalEvidenceRef, GoalWorkAttribution, MarkExecutionRunning, PolicyRevision,
    RegisteredApprovalRequest, RegisteredExecution, TimestampMillis, TransactionBehavior,
    VerificationInputEvidence, VerificationProjection, WorkspaceId, WorkspacePolicy,
    WorkspaceStore, WorkspaceStoreError, associate_work_evidence, map_execution_journal_error,
    workspace_admission_envelopes, workspace_approvals, workspace_executions,
    workspace_verification,
};

impl WorkspaceStore {
    /// Persist one Activity-attributed execution intent before process spawn.
    pub fn begin_execution(
        &mut self,
        command: &BeginExecution,
    ) -> Result<crate::BeginExecutionRecord, WorkspaceStoreError> {
        self.begin_execution_for_goal(command, None)
    }

    pub fn begin_execution_for_goal(
        &mut self,
        command: &BeginExecution,
        goal: Option<GoalWorkAttribution>,
    ) -> Result<crate::BeginExecutionRecord, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = workspace_executions::begin_execution_in_transaction(&transaction, command)?;
        associate_work_evidence(
            &transaction,
            goal,
            GoalEvidenceRef::Execution(command.id()),
            command.observed_at(),
        )?;
        transaction.commit()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Mark an admitted execution as running after the supervisor is owned.
    pub fn mark_execution_running(
        &mut self,
        command: MarkExecutionRunning,
    ) -> Result<RegisteredExecution, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::mark_execution_running(&mut self.connection, command)?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Persist terminal process evidence after every descendant has been reaped.
    pub fn complete_execution(
        &mut self,
        command: &CompleteExecution,
    ) -> Result<RegisteredExecution, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::complete_execution(&mut self.connection, command)
            .map_err(map_execution_journal_error)?;
        self.confirm_execution_journal_commit()?;
        Ok(result)
    }

    /// Atomically retain the validated fixed-name generated package manifest
    /// with the terminal execution outcome.
    pub fn complete_execution_with_generated_package(
        &mut self,
        command: &CompleteExecution,
        manifest: forge_domain::GeneratedPackageManifest,
    ) -> Result<RegisteredExecution, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::complete_execution_with_generated_package(
            &mut self.connection,
            command,
            manifest,
        )
        .map_err(map_execution_journal_error)?;
        self.confirm_execution_journal_commit()?;
        Ok(result)
    }

    /// Persist a typed internal failure when no uncertain process effect remains.
    pub fn fail_execution(
        &mut self,
        command: FailExecution,
    ) -> Result<RegisteredExecution, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::fail_execution(&mut self.connection, command)
            .map_err(map_execution_journal_error)?;
        self.confirm_execution_journal_commit()?;
        Ok(result)
    }

    /// Atomically retain native closure evidence with the exact terminal outcome.
    pub fn complete_execution_with_native_closure(
        &mut self,
        command: &CompleteExecution,
        manifest: Option<forge_domain::GeneratedPackageManifest>,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
    ) -> Result<RegisteredExecution, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let record = workspace_executions::complete_execution_with_native_closure(
            &mut self.connection,
            command,
            manifest,
            closure,
        )
        .map_err(map_execution_journal_error)?;
        self.confirm_execution_journal_commit()?;
        Ok(record)
    }

    /// Retain positive native cleanup evidence with an actual failure result.
    pub fn fail_execution_with_native_closure(
        &mut self,
        command: FailExecution,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
    ) -> Result<RegisteredExecution, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let record = workspace_executions::fail_execution_with_native_closure(
            &mut self.connection,
            command,
            closure,
        )
        .map_err(map_execution_journal_error)?;
        self.confirm_execution_journal_commit()?;
        Ok(record)
    }

    /// Read terminal record, artifact and closure from one durable snapshot.
    pub fn execution_native_closure_snapshot(
        &self,
        execution_id: forge_domain::ExecutionId,
    ) -> Result<
        Option<crate::workspace_executions::native_closure::ExecutionNativeClosureSnapshot>,
        WorkspaceStoreError,
    > {
        self.ensure_live_binding()?;
        let snapshot =
            workspace_executions::get_native_closure_snapshot(&self.connection, execution_id)?;
        self.ensure_live_binding()?;
        Ok(snapshot)
    }

    /// Mark bounded pre-crash execution intents as interrupted during restart.
    pub fn reconcile_interrupted_executions(
        &mut self,
        observed_at: TimestampMillis,
        limit: ExecutionListLimit,
    ) -> Result<Vec<RegisteredExecution>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::reconcile_interrupted_executions(
            &mut self.connection,
            observed_at,
            limit,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Reconcile bounded Starting/Running Executions whose owning Activity
    /// lease is expired at the observed time and has no attached
    /// session-bound Agent participant.
    ///
    /// An attached session-bound participant blocks reconciliation even when the
    /// Activity heartbeat is expired. Activities without any lease are also left
    /// untouched this slice; only proven durable-authority expiry grants recovery
    /// classification.
    pub fn reconcile_expired_authority_executions(
        &mut self,
        observed_at: TimestampMillis,
        limit: ExecutionListLimit,
    ) -> Result<Vec<RegisteredExecution>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::reconcile_expired_authority_executions(
            &mut self.connection,
            observed_at,
            limit,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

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

    /// Read the bounded latest-per-command `VerificationRun` projection.
    pub fn verification_projection(&self) -> Result<VerificationProjection, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace_id = self.workspace()?.id();
        let projection = workspace_verification::projection(&self.connection, workspace_id)?;
        self.ensure_live_binding()?;
        Ok(projection)
    }

    /// Service/operator observation, scoped and read in one SQLite snapshot.
    /// Output blobs are excluded from inventory; mutation authority is unchanged.
    pub fn execution_evidence_inventory(
        &self,
        selection: forge_domain::ExecutionObservationSelection,
        limit: ExecutionListLimit,
    ) -> Result<crate::ExecutionEvidenceInventory, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::observation_inventory(
            &self.connection,
            self.workspace()?.id(),
            selection,
            limit,
        )?;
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

    /// Return only durable generated-artifact metadata; callers derive any
    /// product-cache path from this execution identity outside `SQLite`.
    pub fn generated_package_manifest(
        &self,
        execution_id: ExecutionId,
    ) -> Result<Option<forge_domain::GeneratedPackageManifest>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        workspace_executions::get_generated_package_manifest(&self.connection, execution_id)
            .map_err(WorkspaceStoreError::from)
    }

    /// Read one Agent-originated execution after one `SQLite` snapshot verifies
    /// its Workspace/Activity attribution, immutable provenance, and current
    /// Agent attachment/focus.
    pub fn get_execution_authorized(
        &self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        execution_id: ExecutionId,
        provenance: &ExecutionAgentProvenance,
    ) -> Result<RegisteredExecution, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::get_execution_authorized(
            &self.connection,
            workspace_id,
            activity_id,
            execution_id,
            provenance,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one Agent-owned execution record and bounded output from one
    /// durable `SQLite` snapshot. The live Workspace binding is fenced both
    /// before and after the transaction, just like the existing read APIs.
    pub fn read_execution_authorized(
        &self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        provenance: &ExecutionAgentProvenance,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
    ) -> Result<AuthorizedExecutionRead, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::read_execution_authorized(
            &self.connection,
            workspace_id,
            activity_id,
            provenance,
            cursor,
            max_bytes,
            max_events,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// List bounded execution evidence for one Activity.
    pub fn list_executions(
        &self,
        activity_id: ActivityId,
        limit: ExecutionListLimit,
    ) -> Result<Vec<RegisteredExecution>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::list_executions(&self.connection, activity_id, limit)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Append a bounded batch of incremental output events in one `SQLite`
    /// transaction. A failed batch commits no new event and can be replayed
    /// exactly by the owning coordinator.
    pub fn append_execution_output_events(
        &mut self,
        events: &[ExecutionOutputEvent],
    ) -> Result<(), WorkspaceStoreError> {
        self.append_execution_output_events_with_hook(events, |_| {})
    }

    pub(super) fn append_execution_output_events_with_hook<F>(
        &mut self,
        events: &[ExecutionOutputEvent],
        after_commit: F,
    ) -> Result<(), WorkspaceStoreError>
    where
        F: FnOnce(&mut Self),
    {
        self.ensure_live_binding()?;
        workspace_executions::append_output_events(&mut self.connection, events)
            .map_err(map_execution_journal_error)?;
        after_commit(self);
        self.confirm_execution_journal_commit()?;
        Ok(())
    }

    /// Read a bounded, ordered durable output prefix after the supplied
    /// execution-local cursor. The read is observational and does not consume
    /// output; callers retain the cursor until the corresponding effect is
    /// durably committed elsewhere.
    pub fn read_execution_output_events(
        &self,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
    ) -> Result<ExecutionOutputRead, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::read_output_events(
            &self.connection,
            cursor,
            max_bytes,
            max_events,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one Agent-owned output prefix with execution provenance and the
    /// current Agent snapshot checked by the same `SQLite` transaction.
    pub fn read_execution_output_events_authorized(
        &self,
        activity_id: ActivityId,
        execution_id: ExecutionId,
        provenance: &ExecutionAgentProvenance,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
    ) -> Result<ExecutionOutputRead, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_executions::read_output_events_authorized(
            &self.connection,
            activity_id,
            execution_id,
            provenance,
            cursor,
            max_bytes,
            max_events,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn ensure_workspace_policy(
        &mut self,
        observed_at: TimestampMillis,
    ) -> Result<WorkspacePolicy, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let policy =
            workspace_approvals::ensure_policy(&mut self.connection, workspace.id(), observed_at)?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(policy)
    }

    pub fn get_workspace_policy(&self) -> Result<Option<WorkspacePolicy>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let policy = workspace_approvals::get_policy(&self.connection)?;
        self.ensure_live_binding()?;
        Ok(policy)
    }

    pub fn replace_workspace_policy(
        &mut self,
        policy: &WorkspacePolicy,
        expected_revision: PolicyRevision,
        observed_at: TimestampMillis,
    ) -> Result<WorkspacePolicy, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_approvals::replace_policy(
            &mut self.connection,
            policy,
            expected_revision,
            observed_at,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn insert_pending_approval(
        &mut self,
        request: &RegisteredApprovalRequest,
    ) -> Result<RegisteredApprovalRequest, WorkspaceStoreError> {
        self.insert_pending_approval_for_goal(request, None)
    }

    pub fn insert_pending_approval_for_goal(
        &mut self,
        request: &RegisteredApprovalRequest,
        goal: Option<GoalWorkAttribution>,
    ) -> Result<RegisteredApprovalRequest, WorkspaceStoreError> {
        self.insert_pending_approval_for_goal_with_provenance(request, goal, None)
    }

    /// Persist the exact Agent preimage with a fresh approval in one transaction.
    pub fn insert_pending_approval_for_goal_with_provenance(
        &mut self,
        request: &RegisteredApprovalRequest,
        goal: Option<GoalWorkAttribution>,
        provenance: Option<&forge_domain::ExecutionAgentProvenance>,
    ) -> Result<RegisteredApprovalRequest, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = workspace_approvals::insert_pending_with_provenance_in_transaction(
            &transaction,
            request,
            provenance,
        )?;
        associate_work_evidence(
            &transaction,
            goal,
            GoalEvidenceRef::Approval(request.id()),
            request.created_at(),
        )?;
        transaction.commit()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Persist an audit and its supplied Agent preimage without inventing legacy provenance.
    pub fn insert_approval_audit_for_goal_with_provenance(
        &mut self,
        request: &RegisteredApprovalRequest,
        goal: Option<GoalWorkAttribution>,
        provenance: Option<&forge_domain::ExecutionAgentProvenance>,
    ) -> Result<RegisteredApprovalRequest, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = workspace_approvals::insert_approval_audit_with_provenance_in_transaction(
            &transaction,
            request,
            provenance,
        )?;
        associate_work_evidence(
            &transaction,
            goal,
            GoalEvidenceRef::Approval(request.id()),
            request.created_at(),
        )?;
        transaction.commit()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn get_approval_request(
        &self,
        id: ApprovalRequestId,
    ) -> Result<Option<RegisteredApprovalRequest>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_approvals::get_approval(&self.connection, id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one Approval and its optional durable Execution from one `SQLite`
    /// snapshot. Pending approvals intentionally return `None` for the
    /// Execution component.
    pub fn get_approval_request_with_execution(
        &self,
        id: ApprovalRequestId,
    ) -> Result<
        Option<(
            RegisteredApprovalRequest,
            Option<forge_domain::RegisteredExecution>,
        )>,
        WorkspaceStoreError,
    > {
        self.ensure_live_binding()?;
        let result = workspace_approvals::get_approval_with_execution(&self.connection, id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one Approval, its optional durable Execution, and its optional
    /// exact local Execution Grant from one SQLite snapshot.
    pub fn get_approval_request_with_execution_and_grant(
        &self,
        id: ApprovalRequestId,
    ) -> Result<ApprovalExecutionGrantReadback, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result =
            workspace_approvals::get_approval_with_execution_and_grant(&self.connection, id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn list_pending_approvals(
        &self,
        workspace_id: WorkspaceId,
        limit: ExecutionListLimit,
    ) -> Result<Vec<RegisteredApprovalRequest>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_approvals::list_pending(&self.connection, workspace_id, limit)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn approve_once(
        &mut self,
        approval_id: ApprovalRequestId,
        expected_revision: ApprovalRevision,
        grant_id: ExecutionGrantId,
        observed_at: TimestampMillis,
        grant_expires_at: TimestampMillis,
    ) -> Result<(RegisteredApprovalRequest, ExecutionGrant), WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_approvals::approve_once(
            &mut self.connection,
            approval_id,
            expected_revision,
            grant_id,
            observed_at,
            grant_expires_at,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn decide_pending_approval(
        &mut self,
        approval_id: ApprovalRequestId,
        decision: ApprovalDecision,
        expected_revision: ApprovalRevision,
        observed_at: TimestampMillis,
    ) -> Result<RegisteredApprovalRequest, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_approvals::decide_pending(
            &mut self.connection,
            approval_id,
            decision,
            expected_revision,
            observed_at,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn create_auto_approval_scope(
        &mut self,
        scope: &AutoApprovalScope,
        created_at: TimestampMillis,
    ) -> Result<AutoApprovalScope, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result =
            workspace_approvals::create_auto_scope(&mut self.connection, scope, created_at)?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn get_auto_approval_scope(
        &self,
        id: AutoApprovalScopeId,
    ) -> Result<Option<AutoApprovalScope>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_approvals::get_auto_scope(&self.connection, id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn revoke_auto_approval_scope(
        &mut self,
        id: AutoApprovalScopeId,
        expected_revision: forge_domain::AutoApprovalScopeRevision,
        observed_at: TimestampMillis,
    ) -> Result<AutoApprovalScope, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_approvals::revoke_auto_scope(
            &mut self.connection,
            id,
            expected_revision,
            observed_at,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_grant_and_begin_execution(
        &mut self,
        grant_id: ExecutionGrantId,
        expected_revision: ExecutionGrantRevision,
        request: ExecutionAuthorizationRequest,
        begin: &BeginExecution,
        observed_at: TimestampMillis,
        admission: workspace_approvals::ExecutionAdmissionContext,
        admission_envelope: Option<&workspace_admission_envelopes::AdmissionEnvelopeConsumption>,
    ) -> Result<(ExecutionGrant, crate::BeginExecutionRecord), WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_approvals::consume_grant_and_begin_execution(
            &mut self.connection,
            grant_id,
            expected_revision,
            request,
            begin,
            observed_at,
            admission,
            admission_envelope,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consume_auto_scope_and_begin_execution(
        &mut self,
        scope_id: AutoApprovalScopeId,
        expected_scope_revision: forge_domain::AutoApprovalScopeRevision,
        approval_id: ApprovalRequestId,
        grant_id: ExecutionGrantId,
        request: ExecutionAuthorizationRequest,
        begin: &BeginExecution,
        observed_at: TimestampMillis,
        goal: Option<GoalWorkAttribution>,
        verification: Option<VerificationInputEvidence>,
    ) -> Result<crate::AutoApprovalExecutionRecord, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_approvals::consume_auto_scope_and_begin_execution(
            &mut self.connection,
            scope_id,
            expected_scope_revision,
            approval_id,
            grant_id,
            request,
            begin,
            observed_at,
            goal,
            verification,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }
}
