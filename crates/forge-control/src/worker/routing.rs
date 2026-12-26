use super::{
    ControlClientError, ControlError, ControlErrorCode, ForgeControlRequest, QueueAttribution,
    QueueEnqueueError, ServiceClass, SystemTime, UNIX_EPOCH, WorkspaceDoctorRequest,
};

pub(super) fn queue_timestamp_micros() -> heterarchy_orchestration_policy::TimestampMicros {
    let micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_micros());
    heterarchy_orchestration_policy::TimestampMicros(u64::try_from(micros).unwrap_or(u64::MAX))
}

pub(super) fn map_queue_enqueue_error(error: &QueueEnqueueError) -> ControlClientError {
    match error {
        QueueEnqueueError::Rejected
        | QueueEnqueueError::PartitionLimit
        | QueueEnqueueError::CounterOverflow => ControlClientError::QueueFull,
        QueueEnqueueError::Policy => {
            ControlClientError::Service(ControlError::new(ControlErrorCode::InvalidInput))
        }
        QueueEnqueueError::Closed | QueueEnqueueError::Poisoned => ControlClientError::WorkerClosed,
    }
}

/// Exhaustive server-owned routing key. This is deliberately separate from
/// service class so a UI selection can never choose another Workspace's queue.
// Keep each request variant explicit: several arms carry different concrete
// payload types, so merging same-body arms would weaken typed dispatch clarity.
#[allow(clippy::match_same_arms, clippy::too_many_lines)]
pub(super) fn queue_attribution_for_request(request: &ForgeControlRequest) -> QueueAttribution {
    match request {
        ForgeControlRequest::ExecutionJournalOutput { authority, .. }
        | ForgeControlRequest::ExecutionJournalComplete { authority, .. }
        | ForgeControlRequest::ExecutionJournalCompleteGenerated { authority, .. }
        | ForgeControlRequest::ExecutionJournalFail { authority, .. }
        | ForgeControlRequest::ExecutionJournalReconcileOutput { authority, .. }
        | ForgeControlRequest::ExecutionJournalReconcileTerminal { authority, .. } => {
            QueueAttribution::Workspace(authority.scope().workspace_id())
        }
        ForgeControlRequest::GoalDeletePending { scope, .. } => {
            QueueAttribution::Workspace(scope.workspace_id())
        }
        ForgeControlRequest::GoalDelete { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentAssignmentMutate { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentAssignmentMutateWithSourceClock { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::EvaluationEvidence { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentAssignmentOfferSeal { request, .. }
        | ForgeControlRequest::AgentAssignmentOfferSealGet { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentAssignmentGet { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentBindingReject { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentBindingRejectionRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentAssignmentList { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ActivitySuccessorCreate { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentCoordinationView { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentInboxList { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentBindingReserve { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentBindingReserveReference { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentBindingReservationRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentOperationsDelegation { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentOperationsDelegationReference { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentOperationsDelegationRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentOperationsFreeze { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentOperationsFreezeRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentOperationsExport { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentOperationsFreezeRelease { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentBindingActivate { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentBindingActivateReference { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentBindingActivationRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentDepartureReconcile { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentDepartureReconcileDestination { request, .. } => {
            QueueAttribution::Workspace(request.request.scope.workspace_id())
        }
        ForgeControlRequest::AgentDepartureReconciliationRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::EffectFactOutboxRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::SemanticEventsPage { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::WorkspaceSemanticSnapshot { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentSessionProve { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentSetFocus { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentPublishWorkUpdate { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentList { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentGetContext { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::WriterLeaseAcquire { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::WriterLeaseRenew { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::WriterLeaseRelease { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::WriterLeaseGet { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::WriterLeaseList { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::WriterLeaseRecoveryRelease { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::CoordinatorActor { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::CoordinatorGet { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::CoordinatorClaim { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::CoordinatorTransfer { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentDagPlanCommit { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AgentVerifyExecutionAuthority { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ProjectCommandResolve { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ProjectCommandPrepareVerification { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ProjectCommandList { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::GoalMutation { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::GoalMutationReadback { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagPlanReadback { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ExecutionGetEvidence { request, .. }
        | ForgeControlRequest::ExecutionGetAuthorized { request, .. }
        | ForgeControlRequest::ExecutionOutputReadAuthorized { request, .. }
        | ForgeControlRequest::ExecutionReadAuthorized { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::GoalReviseContract { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::GoalTransition { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::GoalComplete { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagNodeStart { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagNodeSealCandidate { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagNodeComplete { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::LookupSealedDagNodeCandidateForExecution { scope, .. }
        | ForgeControlRequest::PrepareSealedNodeProjectCommandVerification { scope, .. } => {
            QueueAttribution::Workspace(scope.workspace_id())
        }
        ForgeControlRequest::DagNodeUpdate { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagSettle { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunWorkspaceProvision { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunCandidateAdmit { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunCandidateAdmissionGet { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunCandidateSettle { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunCandidateSettlementGet { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunWorkspaceGet { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunMemberCapture { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunConverge { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunSettle { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunSettlementGet { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagRunPurge { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::RecoveryMaintenanceRun { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::HomeTransferSource { command, .. } => {
            QueueAttribution::Workspace(command.scope.workspace_id())
        }
        ForgeControlRequest::RecoveryMaintenanceDurable { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ReplaceWorkspacePolicy { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ApprovalCreate { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ApprovalApproveOnce { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ApprovalDecide { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AutoApprovalScopeCreate { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AutoApprovalScopeRevoke { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ApprovalGrantConsume { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::AutoApprovalConsume { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ApprovalCleanupPermitMint { scope, .. } => {
            QueueAttribution::Workspace(scope.workspace_id())
        }
        ForgeControlRequest::ApprovalCleanupPrepare { permit, .. } => {
            QueueAttribution::Workspace(permit.scope().workspace_id())
        }
        ForgeControlRequest::ApprovalCleanupApply { plan, .. }
        | ForgeControlRequest::ApprovalCleanupObserve { plan, .. } => {
            QueueAttribution::Workspace(plan.permit().scope().workspace_id())
        }
        ForgeControlRequest::ApprovalExpiryPrepare { scope, .. } => {
            QueueAttribution::Workspace(scope.workspace_id())
        }
        ForgeControlRequest::ApprovalExpiryApply { plan, .. }
        | ForgeControlRequest::ApprovalExpiryObserve { plan, .. } => {
            QueueAttribution::Workspace(plan.scope().workspace_id())
        }
        ForgeControlRequest::DiffList { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DiffRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DiffDoctor { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DiffRetentionPlan { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DiffPurge { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DiffArtifactDoctor { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DeleteOrphanDiffArtifact { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ActivitySuccessorGet { scope, .. }
        | ForgeControlRequest::BootstrapActivity { scope, .. }
        | ForgeControlRequest::RenewActivityLease { scope, .. }
        | ForgeControlRequest::RenewActivityLeaseBatch { scope, .. }
        | ForgeControlRequest::CloseActivity { scope, .. }
        | ForgeControlRequest::CloseOwnedActivityBatch { scope, .. }
        | ForgeControlRequest::ReleaseActivityLease { scope, .. }
        | ForgeControlRequest::ReleaseActivityLeaseBatch { scope, .. }
        | ForgeControlRequest::ObserveActivityLeases { scope, .. }
        | ForgeControlRequest::ListActivityProjections { scope, .. }
        | ForgeControlRequest::WorkspaceVerificationPrepare { scope, .. }
        | ForgeControlRequest::ExecutionMarkRunning { scope, .. }
        | ForgeControlRequest::ExecutionComplete { scope, .. }
        | ForgeControlRequest::ExecutionFail { scope, .. }
        | ForgeControlRequest::ExecutionReconcile { scope, .. }
        | ForgeControlRequest::ExecutionGet { scope, .. }
        | ForgeControlRequest::VerificationProjection { scope, .. }
        | ForgeControlRequest::ExecutionEvidenceInventory { scope, .. }
        | ForgeControlRequest::ExecutionEvidenceRead { scope, .. }
        | ForgeControlRequest::ExecutionGeneratedPackage { scope, .. }
        | ForgeControlRequest::ExecutionList { scope, .. }
        | ForgeControlRequest::ExecutionOutputAppendBatch { scope, .. }
        | ForgeControlRequest::ExecutionOutputRead { scope, .. }
        | ForgeControlRequest::GoalCreate { scope, .. }
        | ForgeControlRequest::GoalGet { scope, .. }
        | ForgeControlRequest::GoalList { scope, .. }
        | ForgeControlRequest::GoalReview { scope, .. }
        | ForgeControlRequest::DagGetCurrent { scope, .. }
        | ForgeControlRequest::DagGetRevision { scope, .. }
        | ForgeControlRequest::DagNodeWorkspace { scope, .. }
        | ForgeControlRequest::DagNodeAssignmentSnapshot { scope, .. }
        | ForgeControlRequest::RecoveryLeaseGet { scope, .. }
        | ForgeControlRequest::RecoveryMaintenanceGet { scope, .. }
        | ForgeControlRequest::RecoveryLeaseClaim { scope, .. }
        | ForgeControlRequest::RecoveryLeaseRenew { scope, .. }
        | ForgeControlRequest::RecoveryLeaseRelease { scope, .. }
        | ForgeControlRequest::EnsureWorkspacePolicy { scope, .. }
        | ForgeControlRequest::GetWorkspacePolicy { scope, .. }
        | ForgeControlRequest::AutoApprovalScopeGet { scope, .. }
        | ForgeControlRequest::ApprovalListPending { scope, .. }
        | ForgeControlRequest::ApprovalGet { scope, .. }
        | ForgeControlRequest::ApprovalGetWithGrant { scope, .. }
        | ForgeControlRequest::WorkspaceDoctor {
            request: WorkspaceDoctorRequest { scope },
            ..
        }
        | ForgeControlRequest::WorkspaceQueueSettingsGet { scope, .. } => {
            QueueAttribution::Workspace(scope.workspace_id())
        }
        ForgeControlRequest::DagNodeCompletionReceiptGet { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagNodeCompletionReceiptRefsListCurrent { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ActivityRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ListWorkspaceActivityProjections { request, .. } => {
            QueueAttribution::Workspace(request.expected_workspace_id)
        }
        ForgeControlRequest::WorkspaceQueueSettingsReplace { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::RegisterWorkspace { request, .. } => {
            QueueAttribution::Location(request.locator().location_id())
        }
        ForgeControlRequest::ProbeWorkspaceRegistration { locator, .. } => {
            QueueAttribution::Location(locator.location_id())
        }
        ForgeControlRequest::WorkspaceInventory { location_id, .. }
        | ForgeControlRequest::WorkspaceList { location_id, .. }
        | ForgeControlRequest::WorkspaceDiscover { location_id, .. }
        | ForgeControlRequest::ResolveWorkspace { location_id, .. } => {
            QueueAttribution::Location(*location_id)
        }
        ForgeControlRequest::LocationList { .. }
        | ForgeControlRequest::RegisterLocation { .. }
        | ForgeControlRequest::SetLocationState { .. }
        | ForgeControlRequest::AgentSessionOpen { .. }
        | ForgeControlRequest::AgentSessionResolve { .. }
        | ForgeControlRequest::WorkspaceIdentityDoctor { .. }
        | ForgeControlRequest::Shutdown { .. } => QueueAttribution::Global,
        ForgeControlRequest::LocationRemovalProbe { id, .. } => QueueAttribution::Location(*id),
        ForgeControlRequest::LocationRemove { request, .. } => {
            QueueAttribution::Location(request.id())
        }
    }
}

/// Exhaustive server-owned request classification. Keep every request variant
/// in this match so adding a control authority forces a queue-policy review.
#[allow(clippy::too_many_lines)]
pub(super) fn service_class_for_request(request: &ForgeControlRequest) -> ServiceClass {
    use ServiceClass::{AuthorityControl, Background, Interactive, Liveness, Work};
    match request {
        ForgeControlRequest::BootstrapActivity { .. }
        | ForgeControlRequest::RenewActivityLease { .. }
        | ForgeControlRequest::RenewActivityLeaseBatch { .. }
        | ForgeControlRequest::CloseActivity { .. }
        | ForgeControlRequest::CloseOwnedActivityBatch { .. }
        | ForgeControlRequest::ReleaseActivityLease { .. }
        | ForgeControlRequest::ReleaseActivityLeaseBatch { .. }
        | ForgeControlRequest::ObserveActivityLeases { .. }
        | ForgeControlRequest::ListActivityProjections { .. }
        | ForgeControlRequest::ListWorkspaceActivityProjections { .. }
        | ForgeControlRequest::ActivityRead { .. } => Liveness,
        ForgeControlRequest::AgentCoordinationView { .. }
        | ForgeControlRequest::AgentInboxList { .. }
        | ForgeControlRequest::AgentSessionOpen { .. }
        | ForgeControlRequest::AgentSessionResolve { .. }
        | ForgeControlRequest::AgentBindingReserve { .. }
        | ForgeControlRequest::AgentBindingReserveReference { .. }
        | ForgeControlRequest::AgentBindingReservationRead { .. }
        | ForgeControlRequest::AgentOperationsDelegation { .. }
        | ForgeControlRequest::AgentOperationsDelegationReference { .. }
        | ForgeControlRequest::AgentOperationsDelegationRead { .. }
        | ForgeControlRequest::AgentOperationsFreeze { .. }
        | ForgeControlRequest::AgentOperationsFreezeRead { .. }
        | ForgeControlRequest::AgentOperationsExport { .. }
        | ForgeControlRequest::AgentOperationsFreezeRelease { .. }
        | ForgeControlRequest::AgentBindingActivate { .. }
        | ForgeControlRequest::AgentBindingActivateReference { .. }
        | ForgeControlRequest::AgentBindingActivationRead { .. }
        | ForgeControlRequest::AgentBindingReject { .. }
        | ForgeControlRequest::AgentBindingRejectionRead { .. }
        | ForgeControlRequest::AgentDepartureReconcile { .. }
        | ForgeControlRequest::AgentDepartureReconcileDestination { .. }
        | ForgeControlRequest::AgentDepartureReconciliationRead { .. }
        | ForgeControlRequest::EffectFactOutboxRead { .. }
        | ForgeControlRequest::SemanticEventsPage { .. }
        | ForgeControlRequest::WorkspaceSemanticSnapshot { .. }
        | ForgeControlRequest::AgentSessionProve { .. }
        | ForgeControlRequest::AgentSetFocus { .. }
        | ForgeControlRequest::AgentAssignmentMutate { .. }
        | ForgeControlRequest::AgentAssignmentMutateWithSourceClock { .. }
        | ForgeControlRequest::EvaluationEvidence { .. }
        | ForgeControlRequest::AgentAssignmentOfferSeal { .. }
        | ForgeControlRequest::AgentAssignmentOfferSealGet { .. }
        | ForgeControlRequest::AgentPublishWorkUpdate { .. }
        | ForgeControlRequest::WriterLeaseAcquire { .. }
        | ForgeControlRequest::WriterLeaseRenew { .. }
        | ForgeControlRequest::WriterLeaseRelease { .. }
        | ForgeControlRequest::WriterLeaseGet { .. }
        | ForgeControlRequest::WriterLeaseList { .. }
        | ForgeControlRequest::WriterLeaseRecoveryRelease { .. }
        | ForgeControlRequest::CoordinatorActor { .. }
        | ForgeControlRequest::CoordinatorGet { .. }
        | ForgeControlRequest::CoordinatorClaim { .. }
        | ForgeControlRequest::CoordinatorTransfer { .. }
        | ForgeControlRequest::AgentDagPlanCommit { .. }
        | ForgeControlRequest::ActivitySuccessorCreate { .. }
        | ForgeControlRequest::AgentVerifyExecutionAuthority { .. }
        | ForgeControlRequest::ExecutionGetEvidence { .. }
        | ForgeControlRequest::ExecutionGetAuthorized { .. }
        | ForgeControlRequest::EnsureWorkspacePolicy { .. }
        | ForgeControlRequest::GetWorkspacePolicy { .. }
        | ForgeControlRequest::ReplaceWorkspacePolicy { .. }
        | ForgeControlRequest::WorkspaceQueueSettingsGet { .. }
        | ForgeControlRequest::WorkspaceQueueSettingsReplace { .. }
        | ForgeControlRequest::GoalDelete { .. }
        | ForgeControlRequest::GoalDeletePending { .. }
        | ForgeControlRequest::ApprovalCreate { .. }
        | ForgeControlRequest::ApprovalApproveOnce { .. }
        | ForgeControlRequest::ApprovalDecide { .. }
        | ForgeControlRequest::AutoApprovalScopeCreate { .. }
        | ForgeControlRequest::AutoApprovalScopeRevoke { .. }
        | ForgeControlRequest::AutoApprovalScopeGet { .. }
        | ForgeControlRequest::ApprovalGrantConsume { .. }
        | ForgeControlRequest::AutoApprovalConsume { .. }
        | ForgeControlRequest::ApprovalCleanupPermitMint { .. }
        | ForgeControlRequest::ApprovalCleanupPrepare { .. }
        | ForgeControlRequest::ApprovalCleanupApply { .. }
        | ForgeControlRequest::ApprovalCleanupObserve { .. }
        | ForgeControlRequest::ApprovalExpiryPrepare { .. }
        | ForgeControlRequest::ApprovalExpiryApply { .. }
        | ForgeControlRequest::ApprovalExpiryObserve { .. } => AuthorityControl,
        ForgeControlRequest::LocationRemovalProbe { .. }
        | ForgeControlRequest::LocationList { .. }
        | ForgeControlRequest::RegisterLocation { .. }
        | ForgeControlRequest::SetLocationState { .. }
        | ForgeControlRequest::RegisterWorkspace { .. }
        | ForgeControlRequest::ProbeWorkspaceRegistration { .. }
        | ForgeControlRequest::WorkspaceInventory { .. }
        | ForgeControlRequest::WorkspaceList { .. }
        | ForgeControlRequest::WorkspaceDiscover { .. }
        | ForgeControlRequest::ResolveWorkspace { .. }
        | ForgeControlRequest::WorkspaceDoctor { .. }
        | ForgeControlRequest::WorkspaceIdentityDoctor { .. }
        | ForgeControlRequest::AgentList { .. }
        | ForgeControlRequest::AgentAssignmentGet { .. }
        | ForgeControlRequest::AgentAssignmentList { .. }
        | ForgeControlRequest::AgentGetContext { .. }
        | ForgeControlRequest::ProjectCommandList { .. }
        | ForgeControlRequest::GoalMutationReadback { .. }
        | ForgeControlRequest::DagPlanReadback { .. }
        | ForgeControlRequest::ExecutionGet { .. }
        | ForgeControlRequest::ExecutionList { .. }
        | ForgeControlRequest::ExecutionOutputRead { .. }
        | ForgeControlRequest::ExecutionOutputReadAuthorized { .. }
        | ForgeControlRequest::ExecutionReadAuthorized { .. }
        | ForgeControlRequest::VerificationProjection { .. }
        | ForgeControlRequest::ExecutionEvidenceInventory { .. }
        | ForgeControlRequest::ExecutionEvidenceRead { .. }
        | ForgeControlRequest::GoalGet { .. }
        | ForgeControlRequest::GoalList { .. }
        | ForgeControlRequest::GoalReview { .. }
        | ForgeControlRequest::DagGetCurrent { .. }
        | ForgeControlRequest::DagGetRevision { .. }
        | ForgeControlRequest::DagNodeWorkspace { .. }
        | ForgeControlRequest::DagNodeCompletionReceiptGet { .. }
        | ForgeControlRequest::DagNodeCompletionReceiptRefsListCurrent { .. }
        | ForgeControlRequest::DagNodeAssignmentSnapshot { .. }
        | ForgeControlRequest::DagRunCandidateAdmissionGet { .. }
        | ForgeControlRequest::DagRunWorkspaceGet { .. }
        | ForgeControlRequest::DagRunCandidateSettlementGet { .. }
        | ForgeControlRequest::DagRunSettlementGet { .. }
        | ForgeControlRequest::ActivitySuccessorGet { .. }
        | ForgeControlRequest::DiffList { .. }
        | ForgeControlRequest::DiffRead { .. } => Interactive,
        ForgeControlRequest::LocationRemove { .. }
        | ForgeControlRequest::ProjectCommandResolve { .. }
        | ForgeControlRequest::ProjectCommandPrepareVerification { .. }
        | ForgeControlRequest::WorkspaceVerificationPrepare { .. }
        | ForgeControlRequest::ExecutionMarkRunning { .. }
        | ForgeControlRequest::ExecutionComplete { .. }
        | ForgeControlRequest::ExecutionJournalOutput { .. }
        | ForgeControlRequest::ExecutionJournalComplete { .. }
        | ForgeControlRequest::ExecutionJournalCompleteGenerated { .. }
        | ForgeControlRequest::ExecutionJournalFail { .. }
        | ForgeControlRequest::ExecutionJournalReconcileOutput { .. }
        | ForgeControlRequest::ExecutionJournalReconcileTerminal { .. }
        | ForgeControlRequest::ExecutionFail { .. }
        | ForgeControlRequest::ExecutionReconcile { .. }
        | ForgeControlRequest::ExecutionGeneratedPackage { .. }
        | ForgeControlRequest::ExecutionOutputAppendBatch { .. }
        | ForgeControlRequest::GoalCreate { .. }
        | ForgeControlRequest::GoalMutation { .. }
        | ForgeControlRequest::GoalReviseContract { .. }
        | ForgeControlRequest::GoalTransition { .. }
        | ForgeControlRequest::GoalComplete { .. }
        | ForgeControlRequest::DagNodeStart { .. }
        | ForgeControlRequest::DagNodeSealCandidate { .. }
        | ForgeControlRequest::DagNodeComplete { .. }
        | ForgeControlRequest::LookupSealedDagNodeCandidateForExecution { .. }
        | ForgeControlRequest::PrepareSealedNodeProjectCommandVerification { .. }
        | ForgeControlRequest::DagNodeUpdate { .. }
        | ForgeControlRequest::DagSettle { .. }
        | ForgeControlRequest::DagRunWorkspaceProvision { .. }
        | ForgeControlRequest::DagRunCandidateAdmit { .. }
        | ForgeControlRequest::DagRunCandidateSettle { .. }
        | ForgeControlRequest::DagRunMemberCapture { .. }
        | ForgeControlRequest::DagRunConverge { .. }
        | ForgeControlRequest::DagRunSettle { .. }
        | ForgeControlRequest::DagRunPurge { .. } => Work,
        ForgeControlRequest::RecoveryLeaseGet { .. }
        | ForgeControlRequest::RecoveryLeaseClaim { .. }
        | ForgeControlRequest::RecoveryLeaseRenew { .. }
        | ForgeControlRequest::RecoveryLeaseRelease { .. }
        | ForgeControlRequest::RecoveryMaintenanceRun { .. }
        | ForgeControlRequest::HomeTransferSource { .. }
        | ForgeControlRequest::RecoveryMaintenanceDurable { .. }
        | ForgeControlRequest::RecoveryMaintenanceGet { .. }
        | ForgeControlRequest::ApprovalListPending { .. }
        | ForgeControlRequest::ApprovalGet { .. }
        | ForgeControlRequest::ApprovalGetWithGrant { .. }
        | ForgeControlRequest::DiffDoctor { .. }
        | ForgeControlRequest::DiffRetentionPlan { .. }
        | ForgeControlRequest::DiffPurge { .. }
        | ForgeControlRequest::DiffArtifactDoctor { .. }
        | ForgeControlRequest::DeleteOrphanDiffArtifact { .. }
        | ForgeControlRequest::Shutdown { .. } => Background,
    }
}
