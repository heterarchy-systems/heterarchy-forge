#[cfg(test)]
use super::Receiver;
use super::{
    ActivityBootstrap, ActivityCoordinatorActor, ActivityId, ActivityLeaseOperation,
    ActivityLeaseRevision, ActivityListLimit, ActivityProjection, ActivityReadRequest,
    ActivityReadSnapshot, ActivitySuccessorCreateRequest, AgentBindingActivateReferenceRequest,
    AgentBindingActivateRequest, AgentBindingActivationReadRequest, AgentBindingRejectRequest,
    AgentBindingRejectionReadRequest, AgentBindingReservationReadRequest,
    AgentBindingReserveReferenceRequest, AgentBindingReserveRequest, AgentContextRequest,
    AgentCoordinationQuery, AgentCoordinationView, AgentDagPlanCommitRequest,
    AgentDepartureReconcileDestinationRequest, AgentDepartureReconcileReadRequest,
    AgentDepartureReconcileRequest, AgentExecutionAuthorityRequest, AgentFocusRequest,
    AgentInboxListRequest, AgentListRequest, AgentOperationsDelegateReferenceRequest,
    AgentOperationsDelegationReadRequest, AgentOperationsDelegationRequest,
    AgentOperationsExportRequest, AgentOperationsFreezeReadRequest,
    AgentOperationsFreezeReleaseRequest, AgentOperationsFreezeRequest, AgentSessionProofRequest,
    AgentSessionResolveRequest, AgentWorkUpdateRequest, ApprovalCleanupApplyOutcome,
    ApprovalCleanupAttemptId, ApprovalCleanupOwner, ApprovalCleanupPermit, ApprovalCleanupPlan,
    ApprovalCleanupReadback, ApprovalCleanupSelector, ApprovalCreateRequest,
    ApprovalDecisionRequest, ApprovalExecutionGrantReadback, ApprovalExpiryPlan,
    ApprovalGrantConsumeRequest, ApprovalGrantConsumeResult, ApprovalOnceRequest,
    ApprovalRequestId, Arc, AtomicBool, AuthorizedExecutionRead, AutoApprovalConsumeRequest,
    AutoApprovalConsumeResult, AutoApprovalScope, AutoApprovalScopeCreateRequest,
    AutoApprovalScopeId, AutoApprovalScopeRevokeRequest, ClaimRecoveryLease, CloseActivity,
    CompleteExecution, ControlClientError, ControlError, ControlErrorCode, CoordinatorClaimRequest,
    CoordinatorGetRequest, CoordinatorTransferRequest, DagNodeAssignmentSnapshot,
    DagNodeCompleteRequest, DagNodeCompletionReceiptGetRequest,
    DagNodeCompletionReceiptRefsListCurrentRequest,
    DagNodeCompletionReceiptRefsListCurrentSnapshot, DagNodeCompletionReceiptSnapshot,
    DagNodeEvidenceScope, DagNodeId, DagNodeStartRequest, DagNodeUpdateRequest, DagRevisionNumber,
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest,
    DagRunCandidateSettlementView, DagRunConvergeRequest, DagRunMemberCaptureRequest,
    DagRunPurgeRequest, DagRunSettleOutcome, DagRunSettleRequest, DagRunSettlementGetRequest,
    DagRunSettlementView, DagRunWorkspaceGetRequest, DagRunWorkspaceProvisionRequest,
    DagSettleRequest, DeleteOrphanDiffArtifactRequest, DeleteOrphanDiffArtifactResult,
    DiffArtifactDoctorRequest, DiffArtifactDoctorResult, DiffDoctorRequest, DiffDoctorResult,
    DiffListRequest, DiffListResult, DiffPurgeRequest, DiffPurgeResult, DiffReadRequest,
    DiffReadResult, DiffRetentionPlanRequest, DiffRetentionPlanResult, EffectFactOutboxReadRequest,
    ExecutionGrant, ExecutionId, ExecutionListLimit, ExecutionOutputCursor, ExecutionOutputEvent,
    ExecutionOutputRead, FailExecution, ForgeControlRequest, GoalCompletionRequest,
    GoalContractRevisionRequest, GoalId, GoalLifecycleRequest, GoalListLimit, GoalReview,
    LocationId, LocationRevision, MAX_ACTIVITY_LEASE_OBSERVATION_IDS, MarkExecutionRunning,
    Ordering, PendingControl, PreparedProjectCommandVerification, ProjectCommandListRequest,
    ProjectCommandListResult, QueueMailbox, QueueRuntimeError, QueueStatus,
    RecoveryLeaseClaimOperation, RecoveryMaintenanceLease, RecoveryMaintenanceReport,
    RecoveryMaintenanceRequest, RegisterLocationRequest, RegisteredActivity,
    RegisteredApprovalRequest, RegisteredDagNode, RegisteredExecution, RegisteredGoal,
    RegisteredLocation, ReleaseActivityLease, ReleaseRecoveryLease, RenewActivityLease,
    RenewRecoveryLease, ResolvedWorkspaceScope, Response, RuntimeInstanceId, SetLocationState,
    StoredDagRevision, SyncSender, TimestampMillis, TrySendError, VerificationProjection,
    WorkspaceActivityProjection, WorkspaceActivityProjectionRequest, WorkspaceCatalogEntry,
    WorkspaceDiscoveryEntry, WorkspaceDoctorRequest, WorkspaceDoctorResult, WorkspaceId,
    WorkspaceIdentityDoctorReport, WorkspaceLocator, WorkspacePolicy,
    WorkspacePolicyReplaceRequest, WorkspaceQueueSettingsRequest, WriterLeaseAcquireRequest,
    WriterLeaseGetRequest, WriterLeaseListPage, WriterLeaseListRequest,
    WriterLeaseRecoveryReleaseRequest, WriterLeaseReleaseRequest, WriterLeaseRenewRequest,
    map_queue_enqueue_error, mpsc, queue_attribution_for_request, queue_timestamp_micros,
    service_class_for_request,
};

#[derive(Debug, Clone)]
pub(super) enum ControlSender {
    General(QueueMailbox<ForgeControlRequest>),
    ActivityLease(SyncSender<ForgeControlRequest>),
}

/// Cloneable bounded request handle.  Cloning shares only a channel sender and
/// an atomic admission flag; no mutable application state is shared.
#[derive(Debug, Clone)]
pub struct ForgeControlClient {
    pub(super) sender: ControlSender,
    pub(super) accepting: Arc<AtomicBool>,
}

impl ForgeControlClient {
    /// Run one service-scoped Home source Prepare, `AbortUnstarted`, or Get.
    pub fn home_transfer_source(
        &self,
        command: crate::HomeTransferSourceCommand,
    ) -> Result<crate::HomeTransferSourceResponse, ControlClientError> {
        self.submit(|response| ForgeControlRequest::HomeTransferSource { command, response })
    }
    #[cfg(test)]
    pub(crate) fn journal_test_channel(capacity: usize) -> (Self, Receiver<ForgeControlRequest>) {
        let (sender, receiver) = mpsc::sync_channel(capacity);
        (
            Self::new(
                ControlSender::ActivityLease(sender),
                Arc::new(AtomicBool::new(true)),
            ),
            receiver,
        )
    }

    pub fn activity_read(
        &self,
        request: ActivityReadRequest,
    ) -> Result<ActivityReadSnapshot, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ActivityRead { request, response })
    }
    pub fn goal_delete_pending(
        &self,
        scope: ResolvedWorkspaceScope,
        limit: u32,
    ) -> Result<forge_persistence::GoalDeletionPendingInventory, ControlClientError> {
        self.submit(|response| ForgeControlRequest::GoalDeletePending {
            scope,
            limit,
            response,
        })
    }
    pub fn goal_delete(
        &self,
        request: crate::GoalDeleteRequest,
        product_cache_root: Option<std::path::PathBuf>,
    ) -> Result<crate::GoalDeleteOutcome, ControlClientError> {
        self.submit(|response| ForgeControlRequest::GoalDelete {
            request,
            product_cache_root,
            response,
        })
    }
    pub fn agent_assignment_mutate(
        &self,
        request: crate::AgentAssignmentMutationRequest,
    ) -> Result<forge_domain::RegisteredAgentAssignment, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentAssignmentMutate { request, response })
    }

    /// Mutate a submitted or reviewed assignment while passing the configured
    /// source backend identity through the bounded worker to the source-clock
    /// persistence method. Legacy native callers keep using
    /// [`Self::agent_assignment_mutate`].
    pub fn agent_assignment_mutate_with_source_clock(
        &self,
        request: crate::AgentAssignmentMutationRequest,
        service: crate::EvaluationEvidenceService,
    ) -> Result<forge_domain::RegisteredAgentAssignment, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentAssignmentMutateWithSourceClock {
                request,
                service,
                response,
            },
        )
    }

    /// Execute one closed source-evidence command through the single owner.
    pub fn evaluation_evidence(
        &self,
        request: crate::EvaluationEvidenceRequest,
        service: crate::EvaluationEvidenceService,
    ) -> Result<crate::EvaluationEvidenceResponse, ControlClientError> {
        self.submit(|response| ForgeControlRequest::EvaluationEvidence {
            request,
            service,
            response,
        })
    }

    pub fn agent_assignment_offer_seal(
        &self,
        request: crate::AgentAssignmentOfferSealRequest,
    ) -> Result<forge_persistence::AgentAssignmentOfferSealSnapshot, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentAssignmentOfferSeal { request, response })
    }

    pub fn agent_assignment_offer_seal_get(
        &self,
        request: crate::AgentAssignmentOfferSealRequest,
    ) -> Result<Option<forge_persistence::AgentAssignmentOfferSealSnapshot>, ControlClientError>
    {
        self.submit(
            |response| ForgeControlRequest::AgentAssignmentOfferSealGet { request, response },
        )
    }

    pub fn agent_assignment_get(
        &self,
        request: crate::AgentAssignmentGetRequest,
    ) -> Result<Option<forge_domain::RegisteredAgentAssignment>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentAssignmentGet { request, response })
    }

    pub fn agent_assignment_list(
        &self,
        request: crate::AgentAssignmentListRequest,
    ) -> Result<Vec<forge_domain::AgentAssignmentSummary>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentAssignmentList { request, response })
    }
    pub fn agent_coordination_view(
        &self,
        request: AgentCoordinationQuery,
    ) -> Result<AgentCoordinationView, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentCoordinationView { request, response })
    }

    pub fn agent_inbox_list(
        &self,
        request: AgentInboxListRequest,
    ) -> Result<Vec<forge_domain::InboxEntry>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentInboxList { request, response })
    }

    pub fn agent_session_open(
        &self,
        request: forge_domain::OpenAgentSession,
    ) -> Result<forge_domain::AgentSessionOpenOutcome, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentSessionOpen { request, response })
    }

    pub fn reserve_agent_binding(
        &self,
        request: AgentBindingReserveRequest,
    ) -> Result<forge_persistence::AgentBindingReservation, ControlClientError> {
        self.submit_reserve_agent_binding(request)?.recv()
    }

    pub fn reserve_agent_binding_ref(
        &self,
        request: AgentBindingReserveReferenceRequest,
    ) -> Result<forge_persistence::AgentBindingReservation, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentBindingReserveReference { request, response },
        )
    }

    pub fn submit_reserve_agent_binding(
        &self,
        request: AgentBindingReserveRequest,
    ) -> Result<PendingControl<forge_persistence::AgentBindingReservation>, ControlClientError>
    {
        self.submit_pending(|response| ForgeControlRequest::AgentBindingReserve {
            request,
            response,
        })
    }

    pub fn agent_binding_reservation(
        &self,
        request: AgentBindingReservationReadRequest,
    ) -> Result<Option<forge_persistence::AgentBindingReservation>, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentBindingReservationRead { request, response },
        )
    }

    pub fn delegate_agent_operations(
        &self,
        request: AgentOperationsDelegationRequest,
    ) -> Result<forge_persistence::AgentOperationsDelegation, ControlClientError> {
        self.submit_delegate_agent_operations(request)?.recv()
    }

    pub fn delegate_agent_operations_ref(
        &self,
        request: AgentOperationsDelegateReferenceRequest,
    ) -> Result<forge_persistence::AgentOperationsDelegation, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentOperationsDelegationReference {
                request,
                response,
            },
        )
    }

    pub fn submit_delegate_agent_operations(
        &self,
        request: AgentOperationsDelegationRequest,
    ) -> Result<PendingControl<forge_persistence::AgentOperationsDelegation>, ControlClientError>
    {
        self.submit_pending(|response| ForgeControlRequest::AgentOperationsDelegation {
            request,
            response,
        })
    }

    pub fn agent_operations_delegation(
        &self,
        request: AgentOperationsDelegationReadRequest,
    ) -> Result<Option<forge_persistence::AgentOperationsDelegation>, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentOperationsDelegationRead { request, response },
        )
    }

    pub fn agent_operations_freeze(
        &self,
        request: AgentOperationsFreezeRequest,
    ) -> Result<forge_persistence::AgentOperationsFreeze, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentOperationsFreeze { request, response })
    }

    pub fn agent_operations_freeze_read(
        &self,
        request: AgentOperationsFreezeReadRequest,
    ) -> Result<Option<forge_persistence::AgentOperationsFreeze>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentOperationsFreezeRead { request, response })
    }

    pub fn agent_operations_export(
        &self,
        request: AgentOperationsExportRequest,
    ) -> Result<forge_persistence::AgentOperationsExportPage, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentOperationsExport { request, response })
    }

    pub fn agent_operations_freeze_release(
        &self,
        request: AgentOperationsFreezeReleaseRequest,
    ) -> Result<forge_persistence::AgentOperationsFreeze, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentOperationsFreezeRelease { request, response },
        )
    }

    pub fn activate_agent_binding(
        &self,
        request: AgentBindingActivateRequest,
    ) -> Result<forge_persistence::AgentBindingActivation, ControlClientError> {
        self.submit_activate_agent_binding(request)?.recv()
    }

    pub fn activate_agent_binding_ref(
        &self,
        request: AgentBindingActivateReferenceRequest,
    ) -> Result<forge_persistence::AgentBindingActivation, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentBindingActivateReference { request, response },
        )
    }

    pub fn submit_activate_agent_binding(
        &self,
        request: AgentBindingActivateRequest,
    ) -> Result<PendingControl<forge_persistence::AgentBindingActivation>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::AgentBindingActivate {
            request,
            response,
        })
    }

    pub fn agent_binding_activation(
        &self,
        request: AgentBindingActivationReadRequest,
    ) -> Result<Option<forge_persistence::AgentBindingActivation>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentBindingActivationRead {
            request,
            response,
        })
    }

    pub fn reject_agent_binding(
        &self,
        request: AgentBindingRejectRequest,
    ) -> Result<forge_persistence::AgentBindingRejectionOperation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentBindingReject { request, response })
    }

    pub fn agent_binding_rejection(
        &self,
        request: AgentBindingRejectionReadRequest,
    ) -> Result<Option<forge_persistence::AgentBindingRejectionReceipt>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentBindingRejectionRead { request, response })
    }

    pub fn reconcile_agent_departure(
        &self,
        request: AgentDepartureReconcileRequest,
    ) -> Result<forge_persistence::AgentDepartureReconciliation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentDepartureReconcile { request, response })
    }

    pub fn reconcile_agent_departure_destination(
        &self,
        request: AgentDepartureReconcileDestinationRequest,
    ) -> Result<forge_persistence::AgentDepartureReconciliation, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentDepartureReconcileDestination {
                request,
                response,
            },
        )
    }

    pub fn agent_departure_reconciliation(
        &self,
        request: AgentDepartureReconcileReadRequest,
    ) -> Result<Option<forge_persistence::AgentDepartureReconciliation>, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentDepartureReconciliationRead { request, response },
        )
    }

    pub fn effect_fact_outbox(
        &self,
        request: EffectFactOutboxReadRequest,
    ) -> Result<Vec<forge_persistence::EffectFactOutboxEntry>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::EffectFactOutboxRead { request, response })
    }

    pub fn semantic_events_page(
        &self,
        request: crate::semantic_projection::SemanticEventsPageRequest,
    ) -> Result<crate::semantic_projection::SemanticEventsPageResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::SemanticEventsPage { request, response })
    }

    pub fn workspace_semantic_snapshot(
        &self,
        request: crate::semantic_projection::WorkspaceSemanticSnapshotRequest,
    ) -> Result<crate::semantic_projection::WorkspaceSemanticSnapshotResult, ControlClientError>
    {
        self.submit(|response| ForgeControlRequest::WorkspaceSemanticSnapshot { request, response })
    }

    pub fn agent_session_resolve(
        &self,
        request: AgentSessionResolveRequest,
    ) -> Result<forge_domain::RegisteredAgentSession, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentSessionResolve { request, response })
    }

    pub fn agent_session_prove(
        &self,
        request: AgentSessionProofRequest,
    ) -> Result<forge_domain::RegisteredAgentInstance, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentSessionProve { request, response })
    }
    pub(super) fn new(sender: ControlSender, accepting: Arc<AtomicBool>) -> Self {
        Self { sender, accepting }
    }

    /// Read the bounded general-mailbox projection without entering the
    /// effect-owning worker lane.
    pub fn queue_status(&self) -> Result<QueueStatus, QueueRuntimeError> {
        match &self.sender {
            ControlSender::General(queue) => queue.status(queue_timestamp_micros()),
            ControlSender::ActivityLease(_) => Err(QueueRuntimeError::Closed),
        }
    }

    pub fn workspace_queue_status(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<QueueStatus, QueueRuntimeError> {
        match &self.sender {
            ControlSender::General(queue) => queue.status_for(
                crate::queue::QueueAttribution::Workspace(workspace_id),
                queue_timestamp_micros(),
            ),
            ControlSender::ActivityLease(_) => Err(QueueRuntimeError::Closed),
        }
    }

    pub fn workspace_queue_settings(
        &self,
        scope: ResolvedWorkspaceScope,
    ) -> Result<Option<forge_persistence::RegisteredQueueSettings>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WorkspaceQueueSettingsGet { scope, response })
    }

    pub fn replace_workspace_queue_settings(
        &self,
        request: WorkspaceQueueSettingsRequest,
    ) -> Result<forge_persistence::RegisteredQueueSettings, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::WorkspaceQueueSettingsReplace { request, response },
        )
    }

    pub fn location_list(&self) -> Result<Vec<RegisteredLocation>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::LocationList { response })
    }

    pub fn location_removal_probe(
        &self,
        id: LocationId,
    ) -> Result<crate::LocationRemovalProbe, ControlClientError> {
        self.submit(|response| ForgeControlRequest::LocationRemovalProbe { id, response })
    }

    pub fn location_remove(
        &self,
        request: crate::LocationRemovalRequest,
    ) -> Result<crate::WorkspaceRemovalOutcome, ControlClientError> {
        self.submit(|response| ForgeControlRequest::LocationRemove { request, response })
    }

    /// Register one exact root path as a Location identity through the
    /// single-owner control worker.
    pub fn register_location(
        &self,
        request: RegisterLocationRequest,
    ) -> Result<RegisteredLocation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RegisterLocation { request, response })
    }

    /// Apply one Location enable/disable transition through the
    /// single-owner control worker.
    pub fn set_location_state(
        &self,
        command: SetLocationState,
    ) -> Result<RegisteredLocation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::SetLocationState { command, response })
    }

    pub fn register_workspace(
        &self,
        request: crate::WorkspaceRegistrationRequest,
    ) -> Result<crate::WorkspaceRegistrationOutcome, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RegisterWorkspace { request, response })
    }

    pub fn probe_workspace_registration(
        &self,
        locator: WorkspaceLocator,
    ) -> Result<crate::WorkspaceRegistrationProbe, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ProbeWorkspaceRegistration {
            locator,
            response,
        })
    }

    pub fn workspace_list(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<Vec<WorkspaceCatalogEntry>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WorkspaceList {
            location_id,
            expected_revision,
            response,
        })
    }

    pub fn registered_workspace_inventory(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<crate::WorkspaceInventory, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WorkspaceInventory {
            location_id,
            expected_revision,
            response,
        })
    }

    pub fn workspace_discover(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
    ) -> Result<Vec<WorkspaceDiscoveryEntry>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WorkspaceDiscover {
            location_id,
            expected_revision,
            response,
        })
    }

    pub fn resolve_workspace(
        &self,
        location_id: LocationId,
        expected_revision: LocationRevision,
        locator: WorkspaceLocator,
    ) -> Result<ResolvedWorkspaceScope, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ResolveWorkspace {
            location_id,
            expected_revision,
            locator,
            response,
        })
    }

    pub fn workspace_doctor(
        &self,
        request: WorkspaceDoctorRequest,
    ) -> Result<WorkspaceDoctorResult, ControlClientError> {
        self.submit_workspace_doctor(request)?.recv()
    }

    pub fn workspace_identity_doctor(
        &self,
    ) -> Result<WorkspaceIdentityDoctorReport, ControlClientError> {
        self.submit_workspace_identity_doctor()?.recv()
    }

    pub fn bootstrap_activity(
        &self,
        scope: ResolvedWorkspaceScope,
        caller_activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
    ) -> Result<ActivityBootstrap, ControlClientError> {
        self.submit(|response| ForgeControlRequest::BootstrapActivity {
            scope,
            caller_activity_id,
            runtime_instance_id,
            observed_at,
            lease_until,
            response,
        })
    }

    pub fn activity_successor_create(
        &self,
        request: ActivitySuccessorCreateRequest,
    ) -> Result<forge_domain::ActivitySuccessorResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ActivitySuccessorCreate { request, response })
    }

    pub fn activity_successor_get(
        &self,
        scope: ResolvedWorkspaceScope,
        predecessor_activity_id: ActivityId,
    ) -> Result<
        Option<(
            forge_domain::ActivitySuccessor,
            forge_domain::RegisteredActivity,
        )>,
        ControlClientError,
    > {
        self.submit(|response| ForgeControlRequest::ActivitySuccessorGet {
            scope,
            predecessor_activity_id,
            response,
        })
    }

    pub fn renew_activity_lease(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
    ) -> Result<ActivityLeaseOperation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RenewActivityLease {
            scope,
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            observed_at,
            lease_until,
            response,
        })
    }

    pub fn renew_activity_lease_batch(
        &self,
        scope: ResolvedWorkspaceScope,
        commands: Vec<RenewActivityLease>,
    ) -> Result<ActivityLeaseOperation, ControlClientError> {
        self.submit_renew_activity_lease_batch(scope, commands)?
            .recv()
    }

    pub fn submit_renew_activity_lease_batch(
        &self,
        scope: ResolvedWorkspaceScope,
        commands: Vec<RenewActivityLease>,
    ) -> Result<PendingControl<ActivityLeaseOperation>, ControlClientError> {
        if commands.len() > crate::MAX_ACTIVITY_LEASE_BATCH {
            return Err(ControlClientError::Service(ControlError::new(
                ControlErrorCode::CapacityExceeded,
            )));
        }
        self.submit_pending(|response| ForgeControlRequest::RenewActivityLeaseBatch {
            scope,
            commands,
            response,
        })
    }

    pub fn close_activity(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
    ) -> Result<ActivityLeaseOperation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::CloseActivity {
            scope,
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            response,
        })
    }

    pub fn close_owned_activity_batch(
        &self,
        scope: ResolvedWorkspaceScope,
        commands: Vec<CloseActivity>,
    ) -> Result<ActivityLeaseOperation, ControlClientError> {
        self.submit_close_owned_activity_batch(scope, commands)?
            .recv()
    }

    pub fn submit_close_owned_activity_batch(
        &self,
        scope: ResolvedWorkspaceScope,
        commands: Vec<CloseActivity>,
    ) -> Result<PendingControl<ActivityLeaseOperation>, ControlClientError> {
        if commands.len() > crate::MAX_ACTIVITY_LEASE_BATCH {
            return Err(ControlClientError::Service(ControlError::new(
                ControlErrorCode::CapacityExceeded,
            )));
        }
        self.submit_pending(|response| ForgeControlRequest::CloseOwnedActivityBatch {
            scope,
            commands,
            response,
        })
    }

    pub fn release_activity_lease(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        expected_lease_revision: ActivityLeaseRevision,
    ) -> Result<ActivityLeaseOperation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ReleaseActivityLease {
            scope,
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            response,
        })
    }

    pub fn release_activity_lease_batch(
        &self,
        scope: ResolvedWorkspaceScope,
        commands: Vec<ReleaseActivityLease>,
    ) -> Result<ActivityLeaseOperation, ControlClientError> {
        if commands.len() > crate::MAX_ACTIVITY_LEASE_BATCH {
            return Err(ControlClientError::Service(ControlError::new(
                ControlErrorCode::CapacityExceeded,
            )));
        }
        self.submit(|response| ForgeControlRequest::ReleaseActivityLeaseBatch {
            scope,
            commands,
            response,
        })
    }

    /// Read exact durable Activity rows for observational tracker reconciliation.
    pub fn observe_activity_leases(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_ids: Vec<ActivityId>,
    ) -> Result<Vec<RegisteredActivity>, ControlClientError> {
        if activity_ids.len() > MAX_ACTIVITY_LEASE_OBSERVATION_IDS {
            return Err(ControlClientError::Service(ControlError::new(
                ControlErrorCode::CapacityExceeded,
            )));
        }
        self.submit(|response| ForgeControlRequest::ObserveActivityLeases {
            scope,
            activity_ids,
            response,
        })
    }

    pub fn list_activity_projections(
        &self,
        scope: ResolvedWorkspaceScope,
        now: TimestampMillis,
        limit: ActivityListLimit,
    ) -> Result<Vec<ActivityProjection>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ListActivityProjections {
            scope,
            now,
            limit,
            response,
        })
    }

    pub fn list_workspace_activity_projections(
        &self,
        request: WorkspaceActivityProjectionRequest,
    ) -> Result<WorkspaceActivityProjection, ControlClientError> {
        self.submit_list_workspace_activity_projections(request)?
            .recv()
    }

    /// Nonblocking UI/Desktop admission variant for workspace Activity
    /// projection refresh.
    pub fn submit_list_workspace_activity_projections(
        &self,
        request: WorkspaceActivityProjectionRequest,
    ) -> Result<PendingControl<WorkspaceActivityProjection>, ControlClientError> {
        self.submit_pending(
            |response| ForgeControlRequest::ListWorkspaceActivityProjections { request, response },
        )
    }

    pub fn agent_set_focus(
        &self,
        request: AgentFocusRequest,
    ) -> Result<forge_domain::RegisteredAgentInstance, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentSetFocus { request, response })
    }

    pub fn agent_publish_work_update(
        &self,
        request: AgentWorkUpdateRequest,
    ) -> Result<forge_domain::AgentWorkUpdate, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentPublishWorkUpdate { request, response })
    }

    pub fn agent_list(
        &self,
        request: AgentListRequest,
    ) -> Result<Vec<forge_domain::AgentAttachmentProjection>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentList { request, response })
    }

    pub fn agent_get_context(
        &self,
        request: AgentContextRequest,
    ) -> Result<Option<forge_domain::AgentContextProjection>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentGetContext { request, response })
    }

    pub fn writer_lease_acquire(
        &self,
        request: WriterLeaseAcquireRequest,
    ) -> Result<forge_domain::WriterLease, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WriterLeaseAcquire { request, response })
    }

    pub fn writer_lease_renew(
        &self,
        request: WriterLeaseRenewRequest,
    ) -> Result<forge_domain::WriterLease, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WriterLeaseRenew { request, response })
    }

    pub fn writer_lease_release(
        &self,
        request: WriterLeaseReleaseRequest,
    ) -> Result<forge_domain::WriterLease, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WriterLeaseRelease { request, response })
    }

    pub fn writer_lease_get(
        &self,
        request: WriterLeaseGetRequest,
    ) -> Result<
        Option<(
            forge_domain::WriterLease,
            Option<forge_domain::AgentSessionId>,
        )>,
        ControlClientError,
    > {
        self.submit(|response| ForgeControlRequest::WriterLeaseGet { request, response })
    }

    pub fn writer_lease_list(
        &self,
        request: WriterLeaseListRequest,
    ) -> Result<WriterLeaseListPage, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WriterLeaseList { request, response })
    }

    pub fn writer_lease_release_for_recovery(
        &self,
        request: WriterLeaseRecoveryReleaseRequest,
    ) -> Result<forge_domain::WriterLease, ControlClientError> {
        self.submit(|response| ForgeControlRequest::WriterLeaseRecoveryRelease {
            request,
            response,
        })
    }

    pub fn verify_agent_execution_authority(
        &self,
        request: AgentExecutionAuthorityRequest,
    ) -> Result<(), ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentVerifyExecutionAuthority { request, response },
        )
    }

    pub fn project_command_execution_request_fenced(
        &self,
        request: ProjectCommandListRequest,
        command_id: crate::ProjectCommandId,
        expected_fingerprint: forge_domain::ProjectCommandCatalogFingerprint,
        execution_id: ExecutionId,
    ) -> Result<crate::ResolvedProjectCommandExecution, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ProjectCommandResolve {
            request,
            command_id,
            expected_fingerprint,
            execution_id,
            response,
        })
    }

    pub(crate) fn prepare_project_command_verification(
        &self,
        request: ProjectCommandListRequest,
        command_id: crate::ProjectCommandId,
        expected_fingerprint: forge_domain::ProjectCommandCatalogFingerprint,
        execution_id: ExecutionId,
        cancellation: Arc<AtomicBool>,
    ) -> Result<PreparedProjectCommandVerification, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::ProjectCommandPrepareVerification {
                request,
                command_id,
                expected_fingerprint,
                execution_id,
                cancellation,
                response,
            },
        )
    }

    pub(crate) fn lookup_sealed_dag_node_candidate_for_execution(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        node_attribution: Option<forge_domain::GoalNodeAttribution>,
        execution_id: ExecutionId,
        cancellation: Arc<AtomicBool>,
    ) -> Result<crate::DagNodeCandidateLookup, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::LookupSealedDagNodeCandidateForExecution {
                scope,
                activity_id,
                node_attribution,
                execution_id,
                cancellation,
                response,
            },
        )
    }

    pub(crate) fn prepare_sealed_node_project_command_verification(
        &self,
        scope: ResolvedWorkspaceScope,
        activity: crate::FileActivityScope,
        execution_id: ExecutionId,
        candidate_input: crate::SealedDagNodeCandidateInput,
        cancellation: Arc<AtomicBool>,
    ) -> Result<PreparedProjectCommandVerification, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::PrepareSealedNodeProjectCommandVerification {
                scope,
                activity,
                execution_id,
                candidate_input: Box::new(candidate_input),
                cancellation,
                response,
            },
        )
    }

    pub(crate) fn prepare_workspace_verification_input(
        &self,
        scope: ResolvedWorkspaceScope,
        activity: crate::FileActivityScope,
        input_id: forge_domain::VerificationInputId,
        cancellation: Arc<AtomicBool>,
    ) -> Result<forge_workspace::PublishedVerificationInput, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::WorkspaceVerificationPrepare {
                scope,
                activity,
                input_id,
                cancellation,
                response,
            },
        )
    }

    pub fn project_command_list(
        &self,
        request: ProjectCommandListRequest,
    ) -> Result<ProjectCommandListResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ProjectCommandList { request, response })
    }

    pub fn activity_coordinator_actor(
        &self,
        request: crate::CoordinatorActorRequest,
    ) -> Result<Option<forge_domain::ActivityCoordinatorActor>, ControlClientError> {
        self.submit_activity_coordinator_actor(request)?.recv()
    }

    pub fn submit_activity_coordinator_actor(
        &self,
        request: crate::CoordinatorActorRequest,
    ) -> Result<PendingControl<Option<forge_domain::ActivityCoordinatorActor>>, ControlClientError>
    {
        self.submit_pending(|response| ForgeControlRequest::CoordinatorActor { request, response })
    }

    pub fn activity_coordinator_get(
        &self,
        request: CoordinatorGetRequest,
    ) -> Result<Option<forge_domain::ActivityCoordinatorBinding>, ControlClientError> {
        self.submit_activity_coordinator_get(request)?.recv()
    }

    pub fn submit_activity_coordinator_get(
        &self,
        request: CoordinatorGetRequest,
    ) -> Result<PendingControl<Option<forge_domain::ActivityCoordinatorBinding>>, ControlClientError>
    {
        self.submit_pending(|response| ForgeControlRequest::CoordinatorGet { request, response })
    }

    pub fn activity_coordinator_claim(
        &self,
        request: CoordinatorClaimRequest,
    ) -> Result<forge_domain::ActivityCoordinatorBinding, ControlClientError> {
        self.submit_activity_coordinator_claim(request)?.recv()
    }

    pub fn submit_activity_coordinator_claim(
        &self,
        request: CoordinatorClaimRequest,
    ) -> Result<PendingControl<forge_domain::ActivityCoordinatorBinding>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::CoordinatorClaim { request, response })
    }

    pub fn activity_coordinator_transfer(
        &self,
        request: CoordinatorTransferRequest,
    ) -> Result<forge_domain::ActivityCoordinatorBinding, ControlClientError> {
        self.submit_activity_coordinator_transfer(request)?.recv()
    }

    pub fn submit_activity_coordinator_transfer(
        &self,
        request: CoordinatorTransferRequest,
    ) -> Result<PendingControl<forge_domain::ActivityCoordinatorBinding>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::CoordinatorTransfer {
            request,
            response,
        })
    }

    pub fn agent_dag_plan_commit(
        &self,
        request: AgentDagPlanCommitRequest,
    ) -> Result<forge_persistence::AgentDagPlanCommitResult, ControlClientError> {
        self.submit_agent_dag_plan_commit(request)?.recv()
    }

    pub fn submit_agent_dag_plan_commit(
        &self,
        request: AgentDagPlanCommitRequest,
    ) -> Result<PendingControl<forge_persistence::AgentDagPlanCommitResult>, ControlClientError>
    {
        self.submit_pending(|response| ForgeControlRequest::AgentDagPlanCommit {
            request,
            response,
        })
    }

    pub fn goal_mutation(
        &self,
        request: crate::GoalMutationRequest,
    ) -> Result<forge_persistence::GoalMutationResult, ControlClientError> {
        self.submit_goal_mutation(request)?.recv()
    }
    pub fn submit_goal_mutation(
        &self,
        request: crate::GoalMutationRequest,
    ) -> Result<PendingControl<forge_persistence::GoalMutationResult>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::GoalMutation {
            request: Box::new(request),
            response,
        })
    }

    pub fn goal_mutation_readback(
        &self,
        request: crate::GoalMutationReadbackRequest,
    ) -> Result<Option<forge_domain::GoalMutationReceipt>, ControlClientError> {
        self.submit_goal_mutation_readback(request)?.recv()
    }
    pub fn submit_goal_mutation_readback(
        &self,
        request: crate::GoalMutationReadbackRequest,
    ) -> Result<PendingControl<Option<forge_domain::GoalMutationReceipt>>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::GoalMutationReadback {
            request,
            response,
        })
    }

    pub fn dag_plan_readback(
        &self,
        request: crate::DagPlanReadbackRequest,
    ) -> Result<Option<forge_persistence::AgentDagPlanRecord>, ControlClientError> {
        self.submit_dag_plan_readback(request)?.recv()
    }
    pub fn submit_dag_plan_readback(
        &self,
        request: crate::DagPlanReadbackRequest,
    ) -> Result<PendingControl<Option<forge_persistence::AgentDagPlanRecord>>, ControlClientError>
    {
        self.submit_pending(|response| ForgeControlRequest::DagPlanReadback { request, response })
    }

    pub fn execution_mark_running(
        &self,
        scope: ResolvedWorkspaceScope,
        command: MarkExecutionRunning,
    ) -> Result<RegisteredExecution, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionMarkRunning {
            scope,
            command,
            response,
        })
    }

    pub(crate) fn execution_journal_output(
        &self,
        authority: &crate::execution_journal::ExecutionJournalAuthority,
        events: Vec<ExecutionOutputEvent>,
    ) -> Result<(), ControlClientError> {
        if events.len() > forge_domain::MAX_EXECUTION_OUTPUT_READ_EVENTS {
            return Err(ControlClientError::Service(ControlError::new(
                ControlErrorCode::InvalidInput,
            )));
        }
        self.submit(|response| ForgeControlRequest::ExecutionJournalOutput {
            authority: authority.clone(),
            events,
            response,
        })
    }

    pub(crate) fn execution_journal_complete(
        &self,
        authority: &crate::execution_journal::ExecutionJournalAuthority,
        command: CompleteExecution,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
    ) -> Result<RegisteredExecution, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionJournalComplete {
            authority: authority.clone(),
            command,
            closure,
            response,
        })
    }

    pub(crate) fn execution_journal_complete_generated(
        &self,
        authority: &crate::execution_journal::ExecutionJournalAuthority,
        command: CompleteExecution,
        manifest: forge_domain::GeneratedPackageManifest,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
    ) -> Result<RegisteredExecution, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::ExecutionJournalCompleteGenerated {
                authority: authority.clone(),
                command,
                manifest,
                closure,
                response,
            },
        )
    }

    pub(crate) fn execution_journal_fail(
        &self,
        authority: &crate::execution_journal::ExecutionJournalAuthority,
        command: FailExecution,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
    ) -> Result<RegisteredExecution, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionJournalFail {
            authority: authority.clone(),
            command,
            closure,
            response,
        })
    }

    pub(crate) fn execution_journal_reconcile_output(
        &self,
        authority: &crate::execution_journal::ExecutionJournalAuthority,
        before: &RegisteredExecution,
        events: &[ExecutionOutputEvent],
    ) -> Result<crate::execution_journal::JournalReadback, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::ExecutionJournalReconcileOutput {
                authority: authority.clone(),
                before: before.clone(),
                events: events.to_vec(),
                response,
            },
        )
    }

    pub(crate) fn execution_journal_reconcile_terminal(
        &self,
        authority: &crate::execution_journal::ExecutionJournalAuthority,
        before: &RegisteredExecution,
        command: &crate::execution_journal::JournalTerminalCommand,
        closure: Option<forge_domain::ExecutionNativeClosureFact>,
    ) -> Result<crate::execution_journal::JournalReadback, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::ExecutionJournalReconcileTerminal {
                authority: authority.clone(),
                before: before.clone(),
                command: Box::new(command.clone()),
                closure,
                response,
            },
        )
    }

    pub fn execution_complete(
        &self,
        scope: ResolvedWorkspaceScope,
        command: CompleteExecution,
    ) -> Result<RegisteredExecution, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionComplete {
            scope,
            command,
            response,
        })
    }

    pub fn execution_fail(
        &self,
        scope: ResolvedWorkspaceScope,
        command: FailExecution,
    ) -> Result<RegisteredExecution, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionFail {
            scope,
            command,
            response,
        })
    }

    pub fn reconcile_interrupted_executions(
        &self,
        scope: ResolvedWorkspaceScope,
        observed_at: TimestampMillis,
        limit: ExecutionListLimit,
    ) -> Result<Vec<RegisteredExecution>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionReconcile {
            scope,
            observed_at,
            limit,
            response,
        })
    }

    pub fn execution_get(
        &self,
        scope: ResolvedWorkspaceScope,
        id: ExecutionId,
    ) -> Result<Option<RegisteredExecution>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionGet {
            scope,
            id,
            response,
        })
    }

    pub fn verification_projection(
        &self,
        scope: ResolvedWorkspaceScope,
    ) -> Result<VerificationProjection, ControlClientError> {
        self.submit(|response| ForgeControlRequest::VerificationProjection { scope, response })
    }

    pub fn execution_evidence_inventory(
        &self,
        scope: ResolvedWorkspaceScope,
        selection: forge_domain::ExecutionObservationSelection,
        limit: ExecutionListLimit,
    ) -> Result<forge_persistence::ExecutionEvidenceInventory, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionEvidenceInventory {
            scope,
            selection,
            limit,
            response,
        })
    }

    pub fn execution_evidence_read(
        &self,
        scope: ResolvedWorkspaceScope,
        selection: forge_domain::ExecutionObservationSelection,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
    ) -> Result<forge_persistence::ExecutionEvidenceRead, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionEvidenceRead {
            scope,
            selection,
            id,
            cursor,
            max_bytes,
            max_events,
            response,
        })
    }

    pub fn execution_generated_package_manifest(
        &self,
        scope: ResolvedWorkspaceScope,
        id: ExecutionId,
    ) -> Result<Option<forge_domain::GeneratedPackageManifest>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionGeneratedPackage {
            scope,
            id,
            response,
        })
    }

    pub fn execution_get_authorized_with_generated_package(
        &self,
        request: AgentExecutionAuthorityRequest,
        id: ExecutionId,
    ) -> Result<forge_persistence::AuthorizedExecutionSnapshot, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionGetEvidence {
            request,
            id,
            response,
        })
    }

    pub fn execution_get_authorized(
        &self,
        request: AgentExecutionAuthorityRequest,
        id: ExecutionId,
    ) -> Result<RegisteredExecution, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionGetAuthorized {
            request,
            id,
            response,
        })
    }

    pub fn execution_list(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        limit: ExecutionListLimit,
    ) -> Result<Vec<RegisteredExecution>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionList {
            scope,
            activity_id,
            limit,
            response,
        })
    }

    pub fn execution_output_append_batch(
        &self,
        scope: ResolvedWorkspaceScope,
        events: Vec<ExecutionOutputEvent>,
    ) -> Result<(), ControlClientError> {
        if events.len() > forge_domain::MAX_EXECUTION_OUTPUT_READ_EVENTS {
            return Err(ControlClientError::Service(ControlError::new(
                ControlErrorCode::InvalidInput,
            )));
        }
        self.submit(|response| ForgeControlRequest::ExecutionOutputAppendBatch {
            scope,
            events,
            response,
        })
    }

    pub fn execution_output_read(
        &self,
        scope: ResolvedWorkspaceScope,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
    ) -> Result<ExecutionOutputRead, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionOutputRead {
            scope,
            cursor,
            max_bytes,
            max_events,
            response,
        })
    }

    pub fn execution_output_read_authorized(
        &self,
        request: AgentExecutionAuthorityRequest,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
    ) -> Result<ExecutionOutputRead, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::ExecutionOutputReadAuthorized {
                request,
                id,
                cursor,
                max_bytes,
                max_events,
                response,
            },
        )
    }

    /// Read an Agent-owned execution record and bounded output from one
    /// durable snapshot through the single-owner control worker.
    pub fn execution_read_authorized(
        &self,
        request: AgentExecutionAuthorityRequest,
        id: ExecutionId,
        cursor: ExecutionOutputCursor,
        max_bytes: u64,
        max_events: usize,
    ) -> Result<AuthorizedExecutionRead, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ExecutionReadAuthorized {
            request,
            id,
            cursor,
            max_bytes,
            max_events,
            response,
        })
    }

    pub fn goal_create(
        &self,
        scope: ResolvedWorkspaceScope,
        actor: ActivityCoordinatorActor,
        goal: RegisteredGoal,
    ) -> Result<RegisteredGoal, ControlClientError> {
        self.submit_goal_create(scope, actor, goal)?.recv()
    }

    pub fn submit_goal_create(
        &self,
        scope: ResolvedWorkspaceScope,
        actor: ActivityCoordinatorActor,
        goal: RegisteredGoal,
    ) -> Result<PendingControl<RegisteredGoal>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::GoalCreate {
            scope,
            actor,
            goal,
            response,
        })
    }

    pub fn goal_get(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        goal_id: GoalId,
    ) -> Result<Option<RegisteredGoal>, ControlClientError> {
        self.submit_goal_get(scope, activity_id, goal_id)?.recv()
    }

    pub fn submit_goal_get(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        goal_id: GoalId,
    ) -> Result<PendingControl<Option<RegisteredGoal>>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::GoalGet {
            scope,
            activity_id,
            goal_id,
            response,
        })
    }

    pub fn goal_list(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        limit: GoalListLimit,
    ) -> Result<Vec<RegisteredGoal>, ControlClientError> {
        self.submit_goal_list(scope, activity_id, limit)?.recv()
    }

    pub fn submit_goal_list(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        limit: GoalListLimit,
    ) -> Result<PendingControl<Vec<RegisteredGoal>>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::GoalList {
            scope,
            activity_id,
            limit,
            response,
        })
    }

    pub fn goal_revise_contract(
        &self,
        request: GoalContractRevisionRequest,
    ) -> Result<RegisteredGoal, ControlClientError> {
        self.submit_goal_revise_contract(request)?.recv()
    }

    pub fn submit_goal_revise_contract(
        &self,
        request: GoalContractRevisionRequest,
    ) -> Result<PendingControl<RegisteredGoal>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::GoalReviseContract {
            request,
            response,
        })
    }

    pub fn goal_transition(
        &self,
        request: GoalLifecycleRequest,
    ) -> Result<RegisteredGoal, ControlClientError> {
        self.submit_goal_transition(request)?.recv()
    }

    pub fn submit_goal_transition(
        &self,
        request: GoalLifecycleRequest,
    ) -> Result<PendingControl<RegisteredGoal>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::GoalTransition { request, response })
    }

    pub fn goal_review(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        goal_id: GoalId,
    ) -> Result<GoalReview, ControlClientError> {
        self.submit_goal_review(scope, activity_id, goal_id)?.recv()
    }

    pub fn submit_goal_review(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        goal_id: GoalId,
    ) -> Result<PendingControl<GoalReview>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::GoalReview {
            scope,
            activity_id,
            goal_id,
            response,
        })
    }

    pub fn goal_complete(
        &self,
        request: GoalCompletionRequest,
    ) -> Result<RegisteredGoal, ControlClientError> {
        self.submit_goal_complete(request)?.recv()
    }

    pub fn submit_goal_complete(
        &self,
        request: GoalCompletionRequest,
    ) -> Result<PendingControl<RegisteredGoal>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::GoalComplete { request, response })
    }

    pub fn dag_get_current(
        &self,
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
    ) -> Result<Option<StoredDagRevision>, ControlClientError> {
        self.submit_dag_get_current(scope, goal_id)?.recv()
    }

    pub fn submit_dag_get_current(
        &self,
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
    ) -> Result<PendingControl<Option<StoredDagRevision>>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DagGetCurrent {
            scope,
            goal_id,
            response,
        })
    }

    pub fn dag_node_assignment_snapshot(
        &self,
        scope: ResolvedWorkspaceScope,
        node_scope: DagNodeEvidenceScope,
    ) -> Result<Option<DagNodeAssignmentSnapshot>, ControlClientError> {
        self.submit_dag_node_assignment_snapshot(scope, node_scope)?
            .recv()
    }

    pub fn submit_dag_node_assignment_snapshot(
        &self,
        scope: ResolvedWorkspaceScope,
        node_scope: DagNodeEvidenceScope,
    ) -> Result<PendingControl<Option<DagNodeAssignmentSnapshot>>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DagNodeAssignmentSnapshot {
            scope,
            node_scope,
            response,
        })
    }

    pub fn dag_get_revision(
        &self,
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
        number: DagRevisionNumber,
    ) -> Result<Option<StoredDagRevision>, ControlClientError> {
        self.submit_dag_get_revision(scope, goal_id, number)?.recv()
    }

    pub fn submit_dag_get_revision(
        &self,
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
        number: DagRevisionNumber,
    ) -> Result<PendingControl<Option<StoredDagRevision>>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DagGetRevision {
            scope,
            goal_id,
            number,
            response,
        })
    }

    pub fn dag_node_workspace(
        &self,
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
    ) -> Result<Option<forge_workspace::NodeWorkspaceReceipt>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagNodeWorkspace {
            scope,
            goal_id,
            dag_revision,
            node_id,
            response,
        })
    }

    pub fn dag_node_completion_receipt_get(
        &self,
        request: DagNodeCompletionReceiptGetRequest,
    ) -> Result<DagNodeCompletionReceiptSnapshot, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::DagNodeCompletionReceiptGet { request, response },
        )
    }

    pub fn dag_node_completion_receipt_refs_list_current(
        &self,
        request: DagNodeCompletionReceiptRefsListCurrentRequest,
    ) -> Result<DagNodeCompletionReceiptRefsListCurrentSnapshot, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::DagNodeCompletionReceiptRefsListCurrent {
                request,
                response,
            },
        )
    }

    pub fn dag_node_start(
        &self,
        request: DagNodeStartRequest,
    ) -> Result<RegisteredDagNode, ControlClientError> {
        self.submit_dag_node_start(request)?.recv()
    }

    pub fn submit_dag_node_start(
        &self,
        request: DagNodeStartRequest,
    ) -> Result<PendingControl<RegisteredDagNode>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DagNodeStart { request, response })
    }

    pub fn dag_node_seal_candidate(
        &self,
        request: crate::DagNodeSealCandidateRequest,
    ) -> Result<forge_persistence::DagNodeCandidateRecord, ControlClientError> {
        self.submit_dag_node_seal_candidate(request)?.recv()
    }

    pub fn submit_dag_node_seal_candidate(
        &self,
        request: crate::DagNodeSealCandidateRequest,
    ) -> Result<PendingControl<forge_persistence::DagNodeCandidateRecord>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DagNodeSealCandidate {
            request,
            response,
        })
    }

    pub fn dag_node_complete(
        &self,
        request: DagNodeCompleteRequest,
    ) -> Result<RegisteredDagNode, ControlClientError> {
        self.submit_dag_node_complete(request)?.recv()
    }

    pub fn submit_dag_node_complete(
        &self,
        request: DagNodeCompleteRequest,
    ) -> Result<PendingControl<RegisteredDagNode>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DagNodeComplete { request, response })
    }

    pub fn dag_node_update(
        &self,
        request: DagNodeUpdateRequest,
    ) -> Result<RegisteredDagNode, ControlClientError> {
        self.submit_dag_node_update(request)?.recv()
    }

    pub fn submit_dag_node_update(
        &self,
        request: DagNodeUpdateRequest,
    ) -> Result<PendingControl<RegisteredDagNode>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DagNodeUpdate { request, response })
    }

    pub fn dag_settle(
        &self,
        request: DagSettleRequest,
    ) -> Result<forge_workspace::DagSettlementReceipt, ControlClientError> {
        self.submit_dag_settle(request)?.recv()
    }

    pub fn submit_dag_settle(
        &self,
        request: DagSettleRequest,
    ) -> Result<PendingControl<forge_workspace::DagSettlementReceipt>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DagSettle { request, response })
    }

    pub fn dag_run_workspace_provision(
        &self,
        request: DagRunWorkspaceProvisionRequest,
    ) -> Result<forge_workspace::DagRunWorkspaceReceipt, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagRunWorkspaceProvision { request, response })
    }
    pub fn dag_run_candidate_admit(
        &self,
        request: DagRunCandidateAdmissionRequest,
    ) -> Result<forge_workspace::DagRunCandidateAdmissionReceipt, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagRunCandidateAdmit { request, response })
    }

    pub fn dag_run_candidate_admission_get(
        &self,
        request: DagRunCandidateAdmissionGetRequest,
    ) -> Result<Option<forge_workspace::DagRunCandidateAdmissionReceipt>, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::DagRunCandidateAdmissionGet { request, response },
        )
    }
    pub fn dag_run_candidate_settle(
        &self,
        request: DagRunCandidateSettleRequest,
    ) -> Result<forge_workspace::DagRunCandidateSettlementReceipt, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagRunCandidateSettle { request, response })
    }
    pub fn dag_run_candidate_settlement_get(
        &self,
        request: DagRunCandidateSettlementGetRequest,
    ) -> Result<DagRunCandidateSettlementView, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::DagRunCandidateSettlementGet { request, response },
        )
    }
    pub fn dag_run_workspace_get(
        &self,
        request: DagRunWorkspaceGetRequest,
    ) -> Result<Option<forge_workspace::DagRunWorkspaceReceipt>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagRunWorkspaceGet { request, response })
    }

    pub fn dag_run_member_capture(
        &self,
        request: DagRunMemberCaptureRequest,
    ) -> Result<forge_workspace::DagRunMemberOutputReceipt, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagRunMemberCapture { request, response })
    }

    pub fn dag_run_converge(
        &self,
        request: DagRunConvergeRequest,
    ) -> Result<forge_workspace::DagRunConvergenceOutcome, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagRunConverge { request, response })
    }

    pub fn dag_run_settle(
        &self,
        request: DagRunSettleRequest,
    ) -> Result<DagRunSettleOutcome, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagRunSettle { request, response })
    }

    pub fn dag_run_settlement_get(
        &self,
        request: DagRunSettlementGetRequest,
    ) -> Result<DagRunSettlementView, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagRunSettlementGet { request, response })
    }

    pub fn dag_run_purge(&self, request: DagRunPurgeRequest) -> Result<(), ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagRunPurge { request, response })
    }

    /// Observe the durable Workspace recovery-maintenance lease through the
    /// bounded control worker.  This is a read-only observation.
    pub fn recovery_maintenance_lease(
        &self,
        scope: ResolvedWorkspaceScope,
    ) -> Result<RecoveryMaintenanceLease, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RecoveryLeaseGet { scope, response })
    }

    /// Claim or take over the Workspace recovery-maintenance lease through
    /// the bounded control worker.
    pub fn claim_recovery_maintenance_lease(
        &self,
        scope: ResolvedWorkspaceScope,
        command: ClaimRecoveryLease,
    ) -> Result<RecoveryLeaseClaimOperation, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RecoveryLeaseClaim {
            scope,
            command,
            response,
        })
    }

    /// Renew the owned recovery-maintenance lease with exact fencing.
    pub fn renew_recovery_maintenance_lease(
        &self,
        scope: ResolvedWorkspaceScope,
        command: RenewRecoveryLease,
    ) -> Result<RecoveryMaintenanceLease, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RecoveryLeaseRenew {
            scope,
            command,
            response,
        })
    }

    /// Release the owned recovery-maintenance lease with exact fencing.
    pub fn release_recovery_maintenance_lease(
        &self,
        scope: ResolvedWorkspaceScope,
        command: ReleaseRecoveryLease,
    ) -> Result<RecoveryMaintenanceLease, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RecoveryLeaseRelease {
            scope,
            command,
            response,
        })
    }

    /// Run one explicit leased recovery-maintenance pass through the bounded
    /// control worker.
    pub fn run_recovery_maintenance(
        &self,
        request: RecoveryMaintenanceRequest,
    ) -> Result<RecoveryMaintenanceReport, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RecoveryMaintenanceRun { request, response })
    }

    pub fn run_durable_recovery_maintenance(
        &self,
        request: crate::DurableRecoveryMaintenanceRequest,
    ) -> Result<RecoveryMaintenanceReport, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RecoveryMaintenanceDurable {
            request,
            response,
        })
    }

    pub fn recovery_maintenance_get(
        &self,
        scope: ResolvedWorkspaceScope,
        request_id: uuid::Uuid,
        request_digest: [u8; 32],
    ) -> Result<Option<forge_persistence::RecoveryRunReceipt>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RecoveryMaintenanceGet {
            scope,
            request_id,
            request_digest,
            response,
        })
    }

    pub fn ensure_workspace_policy(
        &self,
        scope: ResolvedWorkspaceScope,
    ) -> Result<WorkspacePolicy, ControlClientError> {
        self.submit(|response| ForgeControlRequest::EnsureWorkspacePolicy { scope, response })
    }

    pub fn get_workspace_policy(
        &self,
        scope: ResolvedWorkspaceScope,
    ) -> Result<Option<WorkspacePolicy>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::GetWorkspacePolicy { scope, response })
    }

    pub fn replace_workspace_policy(
        &self,
        request: WorkspacePolicyReplaceRequest,
    ) -> Result<WorkspacePolicy, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ReplaceWorkspacePolicy { request, response })
    }

    pub fn create_pending_approval(
        &self,
        request: ApprovalCreateRequest,
    ) -> Result<RegisteredApprovalRequest, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalCreate { request, response })
    }

    pub fn list_pending_approvals(
        &self,
        scope: ResolvedWorkspaceScope,
        limit: ExecutionListLimit,
    ) -> Result<Vec<RegisteredApprovalRequest>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalListPending {
            scope,
            limit,
            response,
        })
    }

    pub fn approval_get(
        &self,
        scope: ResolvedWorkspaceScope,
        approval_id: ApprovalRequestId,
    ) -> Result<Option<(RegisteredApprovalRequest, Option<RegisteredExecution>)>, ControlClientError>
    {
        self.submit(|response| ForgeControlRequest::ApprovalGet {
            scope,
            approval_id,
            response,
        })
    }

    pub fn approval_get_with_grant(
        &self,
        scope: ResolvedWorkspaceScope,
        approval_id: ApprovalRequestId,
    ) -> Result<ApprovalExecutionGrantReadback, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalGetWithGrant {
            scope,
            approval_id,
            response,
        })
    }

    pub fn approve_once(
        &self,
        request: ApprovalOnceRequest,
    ) -> Result<(RegisteredApprovalRequest, ExecutionGrant), ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalApproveOnce { request, response })
    }

    pub fn decide_pending_approval(
        &self,
        request: ApprovalDecisionRequest,
    ) -> Result<RegisteredApprovalRequest, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalDecide { request, response })
    }

    pub fn create_auto_approval_scope(
        &self,
        request: AutoApprovalScopeCreateRequest,
    ) -> Result<AutoApprovalScope, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AutoApprovalScopeCreate { request, response })
    }

    pub fn revoke_auto_approval_scope(
        &self,
        request: AutoApprovalScopeRevokeRequest,
    ) -> Result<AutoApprovalScope, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AutoApprovalScopeRevoke { request, response })
    }

    pub fn get_auto_approval_scope(
        &self,
        scope: ResolvedWorkspaceScope,
        id: AutoApprovalScopeId,
    ) -> Result<Option<AutoApprovalScope>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AutoApprovalScopeGet {
            scope,
            id,
            response,
        })
    }

    pub(crate) fn consume_execution_grant(
        &self,
        request: ApprovalGrantConsumeRequest,
    ) -> Result<ApprovalGrantConsumeResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalGrantConsume { request, response })
    }

    pub(crate) fn consume_auto_approval(
        &self,
        request: AutoApprovalConsumeRequest,
    ) -> Result<AutoApprovalConsumeResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AutoApprovalConsume { request, response })
    }

    pub(crate) fn mint_approval_cleanup_permit(
        &self,
        owner: ApprovalCleanupOwner,
        scope: ResolvedWorkspaceScope,
        selector: ApprovalCleanupSelector,
    ) -> Result<ApprovalCleanupPermit, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalCleanupPermitMint {
            owner,
            scope,
            selector,
            response,
        })
    }

    pub(crate) fn prepare_approval_cleanup_plan(
        &self,
        permit: ApprovalCleanupPermit,
        owner: ApprovalCleanupOwner,
        selector: ApprovalCleanupSelector,
        observed_at: TimestampMillis,
        limit: ExecutionListLimit,
    ) -> Result<ApprovalCleanupPlan, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalCleanupPrepare {
            permit,
            owner,
            selector,
            observed_at,
            limit,
            response,
        })
    }

    pub(crate) fn apply_approval_cleanup_plan(
        &self,
        owner: ApprovalCleanupOwner,
        plan: ApprovalCleanupPlan,
        attempt: ApprovalCleanupAttemptId,
    ) -> Result<ApprovalCleanupApplyOutcome, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalCleanupApply {
            owner,
            plan,
            attempt,
            response,
        })
    }

    pub(crate) fn observe_approval_cleanup_plan(
        &self,
        owner: ApprovalCleanupOwner,
        plan: ApprovalCleanupPlan,
    ) -> Result<ApprovalCleanupReadback, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalCleanupObserve {
            owner,
            plan,
            response,
        })
    }

    pub(crate) fn prepare_approval_expiry_plan(
        &self,
        scope: ResolvedWorkspaceScope,
        observed_at: TimestampMillis,
        limit: ExecutionListLimit,
    ) -> Result<ApprovalExpiryPlan, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalExpiryPrepare {
            scope,
            observed_at,
            limit,
            response,
        })
    }

    pub(crate) fn apply_approval_expiry_plan(
        &self,
        plan: ApprovalExpiryPlan,
        attempt: ApprovalCleanupAttemptId,
    ) -> Result<ApprovalCleanupApplyOutcome, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalExpiryApply {
            plan,
            attempt,
            response,
        })
    }

    pub(crate) fn observe_approval_expiry_plan(
        &self,
        plan: ApprovalExpiryPlan,
    ) -> Result<ApprovalCleanupReadback, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ApprovalExpiryObserve { plan, response })
    }

    pub fn diff_list(
        &self,
        request: DiffListRequest,
    ) -> Result<DiffListResult, ControlClientError> {
        self.submit_diff_list(request)?.recv()
    }

    pub fn submit_diff_list(
        &self,
        request: DiffListRequest,
    ) -> Result<PendingControl<DiffListResult>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DiffList { request, response })
    }

    pub fn diff_read(
        &self,
        request: DiffReadRequest,
    ) -> Result<DiffReadResult, ControlClientError> {
        self.submit_diff_read(request)?.recv()
    }

    pub fn submit_diff_read(
        &self,
        request: DiffReadRequest,
    ) -> Result<PendingControl<DiffReadResult>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DiffRead { request, response })
    }

    pub fn diff_doctor(
        &self,
        request: DiffDoctorRequest,
    ) -> Result<DiffDoctorResult, ControlClientError> {
        self.submit_diff_doctor(request)?.recv()
    }

    pub fn submit_diff_doctor(
        &self,
        request: DiffDoctorRequest,
    ) -> Result<PendingControl<DiffDoctorResult>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DiffDoctor { request, response })
    }

    pub fn plan_diff_retention(
        &self,
        request: DiffRetentionPlanRequest,
    ) -> Result<DiffRetentionPlanResult, ControlClientError> {
        self.submit_diff_retention_plan(request)?.recv()
    }

    pub fn submit_diff_retention_plan(
        &self,
        request: DiffRetentionPlanRequest,
    ) -> Result<PendingControl<DiffRetentionPlanResult>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DiffRetentionPlan { request, response })
    }

    pub fn purge_diff(
        &self,
        request: DiffPurgeRequest,
    ) -> Result<DiffPurgeResult, ControlClientError> {
        self.submit_diff_purge(request)?.recv()
    }

    pub fn submit_diff_purge(
        &self,
        request: DiffPurgeRequest,
    ) -> Result<PendingControl<DiffPurgeResult>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DiffPurge { request, response })
    }

    pub fn diff_artifact_doctor(
        &self,
        request: DiffArtifactDoctorRequest,
    ) -> Result<DiffArtifactDoctorResult, ControlClientError> {
        self.submit_diff_artifact_doctor(request)?.recv()
    }

    pub fn submit_diff_artifact_doctor(
        &self,
        request: DiffArtifactDoctorRequest,
    ) -> Result<PendingControl<DiffArtifactDoctorResult>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DiffArtifactDoctor {
            request,
            response,
        })
    }

    pub fn delete_orphan_diff_artifact(
        &self,
        request: DeleteOrphanDiffArtifactRequest,
    ) -> Result<DeleteOrphanDiffArtifactResult, ControlClientError> {
        self.submit_delete_orphan_diff_artifact(request)?.recv()
    }

    pub fn submit_delete_orphan_diff_artifact(
        &self,
        request: DeleteOrphanDiffArtifactRequest,
    ) -> Result<PendingControl<DeleteOrphanDiffArtifactResult>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::DeleteOrphanDiffArtifact {
            request,
            response,
        })
    }

    pub fn submit_workspace_doctor(
        &self,
        request: WorkspaceDoctorRequest,
    ) -> Result<PendingControl<WorkspaceDoctorResult>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::WorkspaceDoctor { request, response })
    }

    pub fn submit_workspace_identity_doctor(
        &self,
    ) -> Result<PendingControl<WorkspaceIdentityDoctorReport>, ControlClientError> {
        self.submit_pending(|response| ForgeControlRequest::WorkspaceIdentityDoctor { response })
    }

    pub(super) fn submit<T, Build>(&self, build: Build) -> Result<T, ControlClientError>
    where
        Build: FnOnce(Response<T>) -> ForgeControlRequest,
    {
        self.submit_pending(build)?.recv()
    }

    pub(super) fn submit_pending<T, Build>(
        &self,
        build: Build,
    ) -> Result<PendingControl<T>, ControlClientError>
    where
        Build: FnOnce(Response<T>) -> ForgeControlRequest,
    {
        if !self.accepting.load(Ordering::Acquire) {
            return Err(ControlClientError::WorkerShuttingDown);
        }
        let (response_sender, response_receiver) = mpsc::sync_channel(1);
        let request = build(response_sender);
        match &self.sender {
            ControlSender::ActivityLease(sender) => {
                sender.try_send(request).map_err(|error| match error {
                    TrySendError::Full(_) => ControlClientError::QueueFull,
                    TrySendError::Disconnected(_) => ControlClientError::WorkerClosed,
                })?;
            }
            ControlSender::General(queue) => {
                let class = service_class_for_request(&request);
                let attribution = queue_attribution_for_request(&request);
                queue
                    .try_enqueue_attribution(attribution, class, request, queue_timestamp_micros())
                    .map_err(|error| map_queue_enqueue_error(&error))?;
            }
        }
        Ok(PendingControl::new(response_receiver))
    }
}

/// Narrow client for Activity lease lifecycle operations.
///
/// This type intentionally does not expose the general control request
/// surface.  It is created only by [`ForgeControlWorker::start_activity_lease`]
/// and must be backed by the separately owned worker returned alongside it.
/// Scope, owner, and lease revisions continue to be validated by the same
/// durable [`ForgeControl`] service and Workspace CAS as general requests.
#[derive(Debug, Clone)]
pub struct ActivityLeaseClient {
    pub(super) client: ForgeControlClient,
}

impl ActivityLeaseClient {
    pub(super) fn new(client: ForgeControlClient) -> Self {
        Self { client }
    }

    /// Bootstrap one caller-selected Activity through the dedicated lease
    /// lane so a long-running general control request cannot delay lease
    /// acquisition behind unrelated work.
    pub fn bootstrap_activity(
        &self,
        scope: ResolvedWorkspaceScope,
        caller_activity_id: ActivityId,
        runtime_instance_id: RuntimeInstanceId,
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
    ) -> Result<ActivityBootstrap, ControlClientError> {
        self.client.bootstrap_activity(
            scope,
            caller_activity_id,
            runtime_instance_id,
            observed_at,
            lease_until,
        )
    }

    /// Renew one bounded batch of caller-owned Activity leases.
    pub fn renew_activity_lease_batch(
        &self,
        scope: ResolvedWorkspaceScope,
        commands: Vec<RenewActivityLease>,
    ) -> Result<ActivityLeaseOperation, ControlClientError> {
        self.client.renew_activity_lease_batch(scope, commands)
    }

    /// Release one bounded batch of caller-owned Activity leases.
    pub fn release_activity_lease_batch(
        &self,
        scope: ResolvedWorkspaceScope,
        commands: Vec<ReleaseActivityLease>,
    ) -> Result<ActivityLeaseOperation, ControlClientError> {
        self.client.release_activity_lease_batch(scope, commands)
    }

    /// Read exact durable Activity rows for observational tracker reconciliation.
    pub fn observe_activity_leases(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_ids: Vec<ActivityId>,
    ) -> Result<Vec<RegisteredActivity>, ControlClientError> {
        self.client.observe_activity_leases(scope, activity_ids)
    }

    /// Close one bounded batch of caller-owned Activity leases.
    pub fn close_owned_activity_batch(
        &self,
        scope: ResolvedWorkspaceScope,
        commands: Vec<CloseActivity>,
    ) -> Result<ActivityLeaseOperation, ControlClientError> {
        self.client.close_owned_activity_batch(scope, commands)
    }

    /// Report whether the dedicated worker is still accepting lease work.
    pub fn is_accepting(&self) -> bool {
        self.client.accepting.load(Ordering::Acquire)
    }
}
