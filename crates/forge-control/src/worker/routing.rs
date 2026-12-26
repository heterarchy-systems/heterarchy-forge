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
        QueueEnqueueError::Rejected | QueueEnqueueError::PartitionLimit => {
            ControlClientError::QueueFull
        }
        QueueEnqueueError::Policy => {
            ControlClientError::Service(ControlError::new(ControlErrorCode::InvalidInput))
        }
        QueueEnqueueError::Closed | QueueEnqueueError::Poisoned => ControlClientError::WorkerClosed,
    }
}

/// Exhaustive server-owned routing key. This is deliberately separate from
/// service class so a UI selection can never choose another Workspace's queue.
#[allow(clippy::too_many_lines)]
pub(super) fn queue_attribution_for_request(request: &ForgeControlRequest) -> QueueAttribution {
    match request {
        ForgeControlRequest::AgentAssignmentMutate { request, .. } => {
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
        ForgeControlRequest::GoalMutation { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::GoalMutationReadback { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DagPlanReadback { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::GoalReviseContract { request, .. } => {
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
        ForgeControlRequest::DiffList { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DiffRead { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::DiffDoctor { request, .. } => {
            QueueAttribution::Workspace(request.scope.workspace_id())
        }
        ForgeControlRequest::ActivitySuccessorGet { scope, .. }
        | ForgeControlRequest::BootstrapActivity { scope, .. }
        | ForgeControlRequest::RenewActivityLease { scope, .. }
        | ForgeControlRequest::RenewActivityLeaseBatch { scope, .. }
        | ForgeControlRequest::CloseActivity { scope, .. }
        | ForgeControlRequest::CloseOwnedActivityBatch { scope, .. }
        | ForgeControlRequest::ReleaseActivityLeaseBatch { scope, .. }
        | ForgeControlRequest::ObserveActivityLeases { scope, .. }
        | ForgeControlRequest::ListActivityProjections { scope, .. }
        | ForgeControlRequest::GoalCreate { scope, .. }
        | ForgeControlRequest::GoalGet { scope, .. }
        | ForgeControlRequest::GoalList { scope, .. }
        | ForgeControlRequest::GoalReview { scope, .. }
        | ForgeControlRequest::DagGetCurrent { scope, .. }
        | ForgeControlRequest::DagGetRevision { scope, .. }
        | ForgeControlRequest::DagNodeWorkspace { scope, .. }
        | ForgeControlRequest::DagNodeAssignmentSnapshot { scope, .. }
        | ForgeControlRequest::WorkspaceDoctor {
            request: WorkspaceDoctorRequest { scope },
            ..
        } => QueueAttribution::Workspace(scope.workspace_id()),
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
        | ForgeControlRequest::AgentSetFocus { .. }
        | ForgeControlRequest::AgentAssignmentMutate { .. }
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
        | ForgeControlRequest::ActivitySuccessorCreate { .. } => AuthorityControl,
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
        | ForgeControlRequest::AgentList { .. }
        | ForgeControlRequest::AgentAssignmentGet { .. }
        | ForgeControlRequest::AgentAssignmentList { .. }
        | ForgeControlRequest::AgentGetContext { .. }
        | ForgeControlRequest::GoalMutationReadback { .. }
        | ForgeControlRequest::DagPlanReadback { .. }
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
        | ForgeControlRequest::GoalCreate { .. }
        | ForgeControlRequest::GoalMutation { .. }
        | ForgeControlRequest::GoalReviseContract { .. }
        | ForgeControlRequest::GoalComplete { .. }
        | ForgeControlRequest::DagNodeStart { .. }
        | ForgeControlRequest::DagNodeSealCandidate { .. }
        | ForgeControlRequest::DagNodeComplete { .. }
        | ForgeControlRequest::DagNodeUpdate { .. }
        | ForgeControlRequest::DagSettle { .. }
        | ForgeControlRequest::DagRunWorkspaceProvision { .. }
        | ForgeControlRequest::DagRunCandidateAdmit { .. }
        | ForgeControlRequest::DagRunCandidateSettle { .. }
        | ForgeControlRequest::DagRunMemberCapture { .. }
        | ForgeControlRequest::DagRunConverge { .. }
        | ForgeControlRequest::DagRunSettle { .. }
        | ForgeControlRequest::DagRunPurge { .. } => Work,
        ForgeControlRequest::RecoveryMaintenanceRun { .. }
        | ForgeControlRequest::DiffDoctor { .. }
        | ForgeControlRequest::Shutdown { .. } => Background,
    }
}
