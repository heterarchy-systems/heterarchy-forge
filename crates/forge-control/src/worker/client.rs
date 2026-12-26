use super::{
    ActivityBootstrap, ActivityCoordinatorActor, ActivityId, ActivityLeaseOperation,
    ActivityLeaseRevision, ActivityListLimit, ActivityProjection, ActivityReadRequest,
    ActivityReadSnapshot, ActivitySuccessorCreateRequest, AgentBindingActivateReferenceRequest,
    AgentBindingActivateRequest, AgentBindingActivationReadRequest, AgentBindingRejectRequest,
    AgentBindingRejectionReadRequest, AgentBindingReservationReadRequest,
    AgentBindingReserveReferenceRequest, AgentBindingReserveRequest, AgentContextRequest,
    AgentCoordinationQuery, AgentCoordinationView, AgentDagPlanCommitRequest,
    AgentDepartureReconcileDestinationRequest, AgentDepartureReconcileReadRequest,
    AgentDepartureReconcileRequest, AgentFocusRequest, AgentInboxListRequest, AgentListRequest,
    AgentOperationsDelegateReferenceRequest, AgentOperationsDelegationReadRequest,
    AgentOperationsDelegationRequest, AgentOperationsFreezeReadRequest,
    AgentOperationsFreezeReleaseRequest, AgentOperationsFreezeRequest, AgentSessionResolveRequest,
    AgentWorkUpdateRequest, Arc, AtomicBool, CloseActivity, ControlClientError, ControlError,
    ControlErrorCode, CoordinatorClaimRequest, CoordinatorGetRequest, CoordinatorTransferRequest,
    DagNodeAssignmentSnapshot, DagNodeCompleteRequest, DagNodeCompletionReceiptGetRequest,
    DagNodeCompletionReceiptRefsListCurrentRequest,
    DagNodeCompletionReceiptRefsListCurrentSnapshot, DagNodeCompletionReceiptSnapshot,
    DagNodeEvidenceScope, DagNodeId, DagNodeStartRequest, DagNodeUpdateRequest, DagRevisionNumber,
    DagRunCandidateAdmissionGetRequest, DagRunCandidateAdmissionRequest,
    DagRunCandidateSettleRequest, DagRunCandidateSettlementGetRequest,
    DagRunCandidateSettlementView, DagRunConvergeRequest, DagRunMemberCaptureRequest,
    DagRunPurgeRequest, DagRunSettleOutcome, DagRunSettleRequest, DagRunSettlementGetRequest,
    DagRunSettlementView, DagRunWorkspaceGetRequest, DagRunWorkspaceProvisionRequest,
    DagSettleRequest, DiffDoctorRequest, DiffDoctorResult, DiffListRequest, DiffListResult,
    DiffReadRequest, DiffReadResult, EffectFactOutboxReadRequest, ForgeControlRequest,
    GoalCompletionRequest, GoalContractRevisionRequest, GoalId, GoalListLimit, GoalReview,
    LocationId, LocationRevision, MAX_ACTIVITY_LEASE_OBSERVATION_IDS, Ordering, PendingControl,
    QueueMailbox, RecoveryMaintenanceReport, RecoveryMaintenanceRequest, RegisterLocationRequest,
    RegisteredActivity, RegisteredDagNode, RegisteredGoal, RegisteredLocation,
    ReleaseActivityLease, RenewActivityLease, ResolvedWorkspaceScope, Response, RuntimeInstanceId,
    SetLocationState, StoredDagRevision, SyncSender, TimestampMillis, TrySendError,
    WorkspaceActivityProjection, WorkspaceActivityProjectionRequest, WorkspaceCatalogEntry,
    WorkspaceDiscoveryEntry, WorkspaceDoctorRequest, WorkspaceDoctorResult, WorkspaceLocator,
    WriterLeaseAcquireRequest, WriterLeaseGetRequest, WriterLeaseListPage, WriterLeaseListRequest,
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
    pub fn activity_read(
        &self,
        request: ActivityReadRequest,
    ) -> Result<ActivityReadSnapshot, ControlClientError> {
        self.submit(|response| ForgeControlRequest::ActivityRead { request, response })
    }
    pub fn agent_assignment_mutate(
        &self,
        request: crate::AgentAssignmentMutationRequest,
        destination_id: uuid::Uuid,
    ) -> Result<forge_domain::RegisteredAgentAssignment, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentAssignmentMutate {
            request,
            destination_id,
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
        self.submit(|response| ForgeControlRequest::AgentBindingReserve { request, response })
    }

    pub fn reserve_agent_binding_ref(
        &self,
        request: AgentBindingReserveReferenceRequest,
    ) -> Result<forge_persistence::AgentBindingReservation, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentBindingReserveReference { request, response },
        )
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
        self.submit(|response| ForgeControlRequest::AgentOperationsDelegation { request, response })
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
        self.submit(|response| ForgeControlRequest::AgentBindingActivate { request, response })
    }

    pub fn activate_agent_binding_ref(
        &self,
        request: AgentBindingActivateReferenceRequest,
    ) -> Result<forge_persistence::AgentBindingActivation, ControlClientError> {
        self.submit(
            |response| ForgeControlRequest::AgentBindingActivateReference { request, response },
        )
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

    pub fn agent_session_resolve(
        &self,
        request: AgentSessionResolveRequest,
    ) -> Result<forge_domain::RegisteredAgentSession, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentSessionResolve { request, response })
    }

    pub(super) fn new(sender: ControlSender, accepting: Arc<AtomicBool>) -> Self {
        Self { sender, accepting }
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
        self.submit(|response| ForgeControlRequest::WorkspaceDoctor { request, response })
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

    pub fn activity_coordinator_actor(
        &self,
        request: crate::CoordinatorActorRequest,
    ) -> Result<Option<forge_domain::ActivityCoordinatorActor>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::CoordinatorActor { request, response })
    }

    pub fn activity_coordinator_get(
        &self,
        request: CoordinatorGetRequest,
    ) -> Result<Option<forge_domain::ActivityCoordinatorBinding>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::CoordinatorGet { request, response })
    }

    pub fn activity_coordinator_claim(
        &self,
        request: CoordinatorClaimRequest,
    ) -> Result<forge_domain::ActivityCoordinatorBinding, ControlClientError> {
        self.submit(|response| ForgeControlRequest::CoordinatorClaim { request, response })
    }

    pub fn activity_coordinator_transfer(
        &self,
        request: CoordinatorTransferRequest,
    ) -> Result<forge_domain::ActivityCoordinatorBinding, ControlClientError> {
        self.submit(|response| ForgeControlRequest::CoordinatorTransfer { request, response })
    }

    pub fn agent_dag_plan_commit(
        &self,
        request: AgentDagPlanCommitRequest,
    ) -> Result<forge_persistence::AgentDagPlanCommitResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::AgentDagPlanCommit { request, response })
    }

    pub fn goal_mutation(
        &self,
        request: crate::GoalMutationRequest,
    ) -> Result<forge_persistence::GoalMutationResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::GoalMutation {
            request: Box::new(request),
            response,
        })
    }
    pub fn goal_mutation_readback(
        &self,
        request: crate::GoalMutationReadbackRequest,
    ) -> Result<Option<forge_domain::GoalMutationReceipt>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::GoalMutationReadback { request, response })
    }
    pub fn dag_plan_readback(
        &self,
        request: crate::DagPlanReadbackRequest,
    ) -> Result<Option<forge_persistence::AgentDagPlanRecord>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagPlanReadback { request, response })
    }

    pub fn goal_create(
        &self,
        scope: ResolvedWorkspaceScope,
        actor: ActivityCoordinatorActor,
        goal: RegisteredGoal,
    ) -> Result<RegisteredGoal, ControlClientError> {
        self.submit(|response| ForgeControlRequest::GoalCreate {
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
        self.submit(|response| ForgeControlRequest::GoalGet {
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
        self.submit(|response| ForgeControlRequest::GoalList {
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
        self.submit(|response| ForgeControlRequest::GoalReviseContract { request, response })
    }

    pub fn goal_review(
        &self,
        scope: ResolvedWorkspaceScope,
        activity_id: ActivityId,
        goal_id: GoalId,
    ) -> Result<GoalReview, ControlClientError> {
        self.submit(|response| ForgeControlRequest::GoalReview {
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
        self.submit(|response| ForgeControlRequest::GoalComplete { request, response })
    }

    pub fn dag_get_current(
        &self,
        scope: ResolvedWorkspaceScope,
        goal_id: GoalId,
    ) -> Result<Option<StoredDagRevision>, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagGetCurrent {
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
        self.submit(|response| ForgeControlRequest::DagNodeAssignmentSnapshot {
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
        self.submit(|response| ForgeControlRequest::DagGetRevision {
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
        self.submit(|response| ForgeControlRequest::DagNodeStart { request, response })
    }

    pub fn dag_node_seal_candidate(
        &self,
        request: crate::DagNodeSealCandidateRequest,
    ) -> Result<forge_persistence::DagNodeCandidateRecord, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagNodeSealCandidate { request, response })
    }

    pub fn dag_node_complete(
        &self,
        request: DagNodeCompleteRequest,
    ) -> Result<RegisteredDagNode, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagNodeComplete { request, response })
    }

    pub fn dag_node_update(
        &self,
        request: DagNodeUpdateRequest,
    ) -> Result<RegisteredDagNode, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagNodeUpdate { request, response })
    }

    pub fn dag_settle(
        &self,
        request: DagSettleRequest,
    ) -> Result<forge_workspace::DagSettlementReceipt, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DagSettle { request, response })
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

    /// Run one explicit leased recovery-maintenance pass through the bounded
    /// control worker.
    pub fn run_recovery_maintenance(
        &self,
        request: RecoveryMaintenanceRequest,
    ) -> Result<RecoveryMaintenanceReport, ControlClientError> {
        self.submit(|response| ForgeControlRequest::RecoveryMaintenanceRun { request, response })
    }

    pub fn diff_list(
        &self,
        request: DiffListRequest,
    ) -> Result<DiffListResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DiffList { request, response })
    }

    pub fn diff_read(
        &self,
        request: DiffReadRequest,
    ) -> Result<DiffReadResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DiffRead { request, response })
    }

    pub fn diff_doctor(
        &self,
        request: DiffDoctorRequest,
    ) -> Result<DiffDoctorResult, ControlClientError> {
        self.submit(|response| ForgeControlRequest::DiffDoctor { request, response })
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

/// Narrow client for Activity lease lifecycle operations, backed by the
/// separately owned worker of [`ForgeControlWorker::start_activity_lease`].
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
}
