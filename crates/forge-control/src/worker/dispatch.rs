use super::{
    ActivityBootstrap, ActivityId, AgentBindingActivateReferenceRequest,
    AgentBindingActivateRequest, AgentBindingRejectRequest, AgentBindingReserveReferenceRequest,
    AgentBindingReserveRequest, AgentOperationsDelegateReferenceRequest,
    AgentOperationsDelegationRequest, ApprovalCreateRequest, ApprovalDecisionRequest,
    ApprovalGrantConsumeRequest, ApprovalOnceRequest, Arc, AtomicBool, AutoApprovalConsumeRequest,
    AutoApprovalScope, AutoApprovalScopeCreateRequest, AutoApprovalScopeRevokeRequest,
    CloseActivity, ControlError, ControlErrorCode, DeleteOrphanDiffArtifactRequest,
    DeleteOrphanDiffArtifactResult, DiffArtifactDoctorRequest, DiffArtifactDoctorResult,
    DiffDoctorRequest, DiffDoctorResult, DiffListRequest, DiffListResult, DiffPurgeRequest,
    DiffPurgeResult, DiffReadRequest, DiffReadResult, DiffRetentionPlanRequest,
    DiffRetentionPlanResult, EvaluationClockReading, ForgeControl, ForgeControlRequest, LocationId,
    LocationRevision, MAX_APPROVAL_WINDOW_MILLIS, MIN_APPROVAL_WINDOW_MILLIS, Ordering,
    OwnedActivityLease, QueueConfigError, QueueMailbox, Receiver, RecoveryLeaseDurationMillis,
    ReleaseActivityLease, ReleaseRecoveryLease, RenewActivityLease, RenewRecoveryLease,
    ResolvedWorkspaceScope, Response, RuntimeInstanceId, SetLocationState, ShutdownReport,
    SystemTime, TimestampMillis, UNIX_EPOCH, WorkspaceDoctorRequest, WorkspaceDoctorResult,
    WorkspaceIdentityDoctorReport, WorkspaceLocator, WorkspacePolicyReplaceRequest,
    WorkspaceStoreError, WriterLeaseAcquireRequest, WriterLeaseReleaseRequest,
    WriterLeaseRenewRequest, drain_queued_queue, drain_queued_requests, reject_queued_execution,
    send_response,
};

pub(super) fn dispatch_general_request(
    control: &mut ForgeControl,
    queue: &QueueMailbox<ForgeControlRequest>,
    request: ForgeControlRequest,
) {
    match request {
        // Location registration/state transitions are the only requests that
        // need the worker's exclusive (&mut) control ownership.
        ForgeControlRequest::RegisterLocation { request, response } => {
            send_response(&response, control.register_location(request));
        }
        ForgeControlRequest::SetLocationState { command, response } => {
            let result = runtime_timestamp_millis().and_then(|observed_at| {
                let command = SetLocationState::new(
                    command.id(),
                    command.expected_revision(),
                    command.state(),
                    observed_at,
                );
                control.set_location_state(&command)
            });
            send_response(&response, result);
        }
        ForgeControlRequest::LocationRemove { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|observed_at| control.location_remove(&request, observed_at));
            send_response(&response, result);
        }
        ForgeControlRequest::RegisterWorkspace { request, response } => {
            send_response(&response, control.register_workspace(&request));
        }
        ForgeControlRequest::ResolveWorkspace {
            location_id,
            expected_revision,
            locator,
            response,
        } => dispatch_resolve_workspace(
            control,
            queue,
            location_id,
            expected_revision,
            &locator,
            &response,
        ),
        request => dispatch_request(control, request),
    }
}

pub(super) fn run_activity_lease_worker(
    control: &ForgeControl,
    receiver: &Receiver<ForgeControlRequest>,
    accepting: &Arc<AtomicBool>,
) {
    while let Ok(request) = receiver.recv() {
        match request {
            ForgeControlRequest::Shutdown {
                owned_activities,
                response,
            } => {
                accepting.store(false, Ordering::Release);
                let report = close_owned_activities(control, owned_activities);
                drain_queued_requests(receiver);
                if let Some(response) = response {
                    let _ignored = response.send(report);
                }
                break;
            }
            request => dispatch_request(control, request),
        }
    }
}

pub(super) fn handle_shutdown_request(
    control: &ForgeControl,
    queue: &QueueMailbox<ForgeControlRequest>,
    request: ForgeControlRequest,
    accepting: &Arc<AtomicBool>,
) {
    let ForgeControlRequest::Shutdown {
        owned_activities,
        response,
    } = request
    else {
        return;
    };
    accepting.store(false, Ordering::Release);
    let report = close_owned_activities(control, owned_activities);
    drain_queued_queue(queue);
    if let Some(response) = response {
        let _ignored = response.send(report);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "Exhaustive thin routing keeps every typed request visible; no application policy is implemented in this dispatcher."
)]
pub(super) fn dispatch_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::WorkspaceInventory {
            location_id,
            expected_revision,
            response,
        } => {
            send_response(
                &response,
                control.registered_workspace_inventory(location_id, expected_revision),
            );
        }
        ForgeControlRequest::RegisterWorkspace { response, .. } => {
            send_response(
                &response,
                Err(ControlError::new(ControlErrorCode::InvalidInput)),
            );
        }
        ForgeControlRequest::ProbeWorkspaceRegistration { locator, response } => {
            send_response(&response, control.probe_workspace_registration(&locator));
        }
        ForgeControlRequest::GoalDeletePending {
            scope,
            limit,
            response,
        } => send_response(&response, control.goal_delete_pending(&scope, limit)),
        ForgeControlRequest::GoalDelete {
            request,
            product_cache_root,
            response,
        } => send_response(
            &response,
            control.goal_delete(&request, product_cache_root.as_deref()),
        ),
        ForgeControlRequest::LocationList { response } => {
            send_response(&response, control.location_list());
        }
        ForgeControlRequest::LocationRemovalProbe { id, response } => {
            send_response(&response, control.location_removal_probe(id));
        }
        ForgeControlRequest::LocationRemove { response, .. } => {
            send_response(
                &response,
                Err(ControlError::new(ControlErrorCode::InvalidInput)),
            );
        }
        // Location writes are owned by the general worker's exclusive control
        // access; reaching this shared match proves lane misuse.
        ForgeControlRequest::RegisterLocation { response, .. }
        | ForgeControlRequest::SetLocationState { response, .. } => {
            send_response(
                &response,
                Err(ControlError::new(ControlErrorCode::InvalidInput)),
            );
        }
        ForgeControlRequest::WorkspaceList {
            location_id,
            expected_revision,
            response,
        } => send_response(
            &response,
            control.workspace_list(location_id, expected_revision),
        ),
        ForgeControlRequest::WorkspaceDiscover {
            location_id,
            expected_revision,
            response,
        } => send_response(
            &response,
            control.workspace_discover(location_id, expected_revision),
        ),
        ForgeControlRequest::ResolveWorkspace {
            location_id,
            expected_revision,
            locator,
            response,
        } => send_response(
            &response,
            control.resolve_workspace(location_id, expected_revision, &locator),
        ),
        ForgeControlRequest::ActivitySuccessorCreate { request, response } => {
            send_response(&response, control.activity_successor_create(&request));
        }
        ForgeControlRequest::ActivitySuccessorGet {
            scope,
            predecessor_activity_id,
            response,
        } => send_response(
            &response,
            control.activity_successor_get(&scope, predecessor_activity_id),
        ),
        ForgeControlRequest::BootstrapActivity {
            scope,
            caller_activity_id,
            runtime_instance_id,
            observed_at,
            lease_until,
            response,
        } => dispatch_bootstrap_activity(
            control,
            &scope,
            caller_activity_id,
            runtime_instance_id,
            observed_at,
            lease_until,
            &response,
        ),
        ForgeControlRequest::SemanticEventsPage { request, response } => {
            send_response(&response, control.semantic_events_page(&request));
        }
        ForgeControlRequest::WorkspaceSemanticSnapshot { request, response } => {
            send_response(&response, control.workspace_semantic_snapshot(&request));
        }
        request => dispatch_agent_or_activity_request(control, request),
    }
}

pub(super) fn dispatch_agent_or_activity_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) {
    match request {
        request @ (ForgeControlRequest::AgentSessionOpen { .. }
        | ForgeControlRequest::AgentCoordinationView { .. }
        | ForgeControlRequest::AgentInboxList { .. }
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
        | ForgeControlRequest::AgentDepartureReconcile { .. }
        | ForgeControlRequest::AgentDepartureReconcileDestination { .. }
        | ForgeControlRequest::AgentDepartureReconciliationRead { .. }
        | ForgeControlRequest::EffectFactOutboxRead { .. }
        | ForgeControlRequest::AgentSessionProve { .. }
        | ForgeControlRequest::AgentSetFocus { .. }
        | ForgeControlRequest::AgentVerifyExecutionAuthority { .. }
        | ForgeControlRequest::AgentAssignmentMutate { .. }
        | ForgeControlRequest::AgentAssignmentMutateWithSourceClock { .. }
        | ForgeControlRequest::EvaluationEvidence { .. }
        | ForgeControlRequest::AgentAssignmentOfferSeal { .. }
        | ForgeControlRequest::AgentAssignmentOfferSealGet { .. }
        | ForgeControlRequest::AgentPublishWorkUpdate { .. }
        | ForgeControlRequest::AgentList { .. }
        | ForgeControlRequest::AgentAssignmentGet { .. }
        | ForgeControlRequest::AgentAssignmentList { .. }
        | ForgeControlRequest::AgentGetContext { .. }
        | ForgeControlRequest::WriterLeaseAcquire { .. }
        | ForgeControlRequest::WriterLeaseRenew { .. }
        | ForgeControlRequest::WriterLeaseRelease { .. }
        | ForgeControlRequest::WriterLeaseGet { .. }
        | ForgeControlRequest::WriterLeaseList { .. }
        | ForgeControlRequest::WriterLeaseRecoveryRelease { .. }
        | ForgeControlRequest::AgentDagPlanCommit { .. }
        | ForgeControlRequest::CoordinatorActor { .. }
        | ForgeControlRequest::CoordinatorGet { .. }
        | ForgeControlRequest::CoordinatorClaim { .. }
        | ForgeControlRequest::CoordinatorTransfer { .. }) => {
            dispatch_agent_request(control, request);
        }
        other => dispatch_activity_request(control, other),
    }
}

pub(super) fn dispatch_bootstrap_activity(
    control: &ForgeControl,
    scope: &ResolvedWorkspaceScope,
    caller_activity_id: ActivityId,
    runtime_instance_id: RuntimeInstanceId,
    observed_at: TimestampMillis,
    lease_until: TimestampMillis,
    response: &Response<ActivityBootstrap>,
) {
    let result =
        runtime_lease_window(observed_at, lease_until).and_then(|(observed_at, lease_until)| {
            control.bootstrap_activity(
                scope,
                caller_activity_id,
                runtime_instance_id,
                observed_at,
                lease_until,
            )
        });
    let _ignored = response.send(result);
}

pub(super) fn dispatch_workspace_doctor(
    control: &ForgeControl,
    request: &WorkspaceDoctorRequest,
    response: &Response<WorkspaceDoctorResult>,
) {
    let _ignored = response.send(control.workspace_doctor(request));
}

pub(super) fn dispatch_workspace_identity_doctor(
    control: &ForgeControl,
    response: &Response<WorkspaceIdentityDoctorReport>,
) {
    let _ignored = response.send(control.workspace_identity_doctor());
}

pub(super) fn dispatch_resolve_workspace(
    control: &ForgeControl,
    queue: &QueueMailbox<ForgeControlRequest>,
    location_id: LocationId,
    expected_revision: LocationRevision,
    locator: &WorkspaceLocator,
    response: &Response<ResolvedWorkspaceScope>,
) {
    let result = control
        .resolve_workspace(location_id, expected_revision, locator)
        .and_then(|scope| {
            let settings = control.workspace_queue_settings(&scope)?;
            let preference = settings.map(|saved| (saved.capacity(), saved.revision().get()));
            queue
                .install_workspace_preference(scope.workspace_id(), preference)
                .map_err(|error| map_queue_preference_install_error(&error))?;
            Ok(scope)
        });
    let _ignored = response.send(result);
}

pub(super) fn map_queue_preference_install_error(error: &QueueConfigError) -> ControlError {
    match error {
        QueueConfigError::StalePersistedRevision { .. }
        | QueueConfigError::PersistedPreferenceConflict => {
            ControlError::new(ControlErrorCode::WorkspaceQueueSettingsConflict)
        }
        QueueConfigError::Closed => ControlError::new(ControlErrorCode::WorkerClosed),
        _ => ControlError::new(ControlErrorCode::CapacityExceeded),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn dispatch_activity_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        request @ (ForgeControlRequest::AgentBindingReject { .. }
        | ForgeControlRequest::AgentBindingRejectionRead { .. }) => {
            dispatch_agent_request(control, request);
        }
        ForgeControlRequest::WorkspaceInventory {
            location_id,
            expected_revision,
            response,
        } => {
            send_response(
                &response,
                control.registered_workspace_inventory(location_id, expected_revision),
            );
        }
        ForgeControlRequest::RegisterWorkspace { response, .. } => {
            send_response(
                &response,
                Err(ControlError::new(ControlErrorCode::InvalidInput)),
            );
        }
        ForgeControlRequest::ProbeWorkspaceRegistration { locator, response } => {
            send_response(&response, control.probe_workspace_registration(&locator));
        }
        ForgeControlRequest::ActivitySuccessorCreate { request, response } => {
            let _ignored = response.send(control.activity_successor_create(&request));
        }
        ForgeControlRequest::ActivitySuccessorGet {
            scope,
            predecessor_activity_id,
            response,
        } => {
            let _ignored =
                response.send(control.activity_successor_get(&scope, predecessor_activity_id));
        }
        ForgeControlRequest::SemanticEventsPage { request, response } => {
            let _ignored = response.send(control.semantic_events_page(&request));
        }
        ForgeControlRequest::WorkspaceSemanticSnapshot { request, response } => {
            let _ignored = response.send(control.workspace_semantic_snapshot(&request));
        }
        request @ (ForgeControlRequest::ApprovalCleanupPermitMint { .. }
        | ForgeControlRequest::ApprovalCleanupPrepare { .. }
        | ForgeControlRequest::ApprovalCleanupApply { .. }
        | ForgeControlRequest::ApprovalCleanupObserve { .. }) => {
            dispatch_approval_cleanup_request(control, request);
        }
        request @ (ForgeControlRequest::ApprovalExpiryPrepare { .. }
        | ForgeControlRequest::ApprovalExpiryApply { .. }
        | ForgeControlRequest::ApprovalExpiryObserve { .. }) => {
            dispatch_approval_expiry_request(control, request);
        }
        ForgeControlRequest::WorkspaceDoctor { request, response } => {
            dispatch_workspace_doctor(control, &request, &response);
        }
        ForgeControlRequest::WorkspaceIdentityDoctor { response } => {
            dispatch_workspace_identity_doctor(control, &response);
        }
        // Location writes are owned by the general worker's exclusive control
        // access; reaching this lane proves request misuse.
        ForgeControlRequest::RegisterLocation { response, .. }
        | ForgeControlRequest::SetLocationState { response, .. } => {
            send_response(
                &response,
                Err(ControlError::new(ControlErrorCode::InvalidInput)),
            );
        }
        request @ (ForgeControlRequest::LocationList { .. }
        | ForgeControlRequest::LocationRemovalProbe { .. }
        | ForgeControlRequest::LocationRemove { .. }
        | ForgeControlRequest::WorkspaceList { .. }
        | ForgeControlRequest::WorkspaceDiscover { .. }
        | ForgeControlRequest::ResolveWorkspace { .. }
        | ForgeControlRequest::BootstrapActivity { .. }
        | ForgeControlRequest::AgentSessionOpen { .. }
        | ForgeControlRequest::AgentCoordinationView { .. }
        | ForgeControlRequest::AgentInboxList { .. }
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
        | ForgeControlRequest::AgentDepartureReconcile { .. }
        | ForgeControlRequest::AgentDepartureReconcileDestination { .. }
        | ForgeControlRequest::AgentDepartureReconciliationRead { .. }
        | ForgeControlRequest::EffectFactOutboxRead { .. }
        | ForgeControlRequest::AgentSessionProve { .. }
        | ForgeControlRequest::AgentSetFocus { .. }
        | ForgeControlRequest::AgentVerifyExecutionAuthority { .. }
        | ForgeControlRequest::AgentAssignmentMutate { .. }
        | ForgeControlRequest::AgentAssignmentMutateWithSourceClock { .. }
        | ForgeControlRequest::EvaluationEvidence { .. }
        | ForgeControlRequest::AgentAssignmentOfferSeal { .. }
        | ForgeControlRequest::AgentAssignmentOfferSealGet { .. }
        | ForgeControlRequest::AgentPublishWorkUpdate { .. }
        | ForgeControlRequest::AgentList { .. }
        | ForgeControlRequest::AgentAssignmentGet { .. }
        | ForgeControlRequest::AgentAssignmentList { .. }
        | ForgeControlRequest::AgentGetContext { .. }
        | ForgeControlRequest::WriterLeaseAcquire { .. }
        | ForgeControlRequest::WriterLeaseRenew { .. }
        | ForgeControlRequest::WriterLeaseRelease { .. }
        | ForgeControlRequest::WriterLeaseGet { .. }
        | ForgeControlRequest::WriterLeaseList { .. }
        | ForgeControlRequest::WriterLeaseRecoveryRelease { .. }
        | ForgeControlRequest::AgentDagPlanCommit { .. }
        | ForgeControlRequest::CoordinatorActor { .. }
        | ForgeControlRequest::CoordinatorGet { .. }
        | ForgeControlRequest::CoordinatorClaim { .. }
        | ForgeControlRequest::CoordinatorTransfer { .. }) => {
            dispatch_request(control, request);
        }
        ForgeControlRequest::RenewActivityLease {
            scope,
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            observed_at,
            lease_until,
            response,
        } => {
            let result = runtime_lease_window(observed_at, lease_until).and_then(
                |(observed_at, lease_until)| {
                    control.renew_activity_lease(
                        &scope,
                        activity_id,
                        runtime_instance_id,
                        expected_lease_revision,
                        observed_at,
                        lease_until,
                    )
                },
            );
            let _ignored = response.send(result);
        }
        ForgeControlRequest::RenewActivityLeaseBatch { .. }
        | ForgeControlRequest::CloseOwnedActivityBatch { .. }
        | ForgeControlRequest::ReleaseActivityLease { .. }
        | ForgeControlRequest::ReleaseActivityLeaseBatch { .. }
        | ForgeControlRequest::ObserveActivityLeases { .. }
        | ForgeControlRequest::ListActivityProjections { .. }
        | ForgeControlRequest::ListWorkspaceActivityProjections { .. }
        | ForgeControlRequest::ActivityRead { .. }
        | ForgeControlRequest::ProjectCommandResolve { .. }
        | ForgeControlRequest::ProjectCommandPrepareVerification { .. }
        | ForgeControlRequest::WorkspaceVerificationPrepare { .. }
        | ForgeControlRequest::ProjectCommandList { .. }
        | ForgeControlRequest::GoalMutationReadback { .. }
        | ForgeControlRequest::DagPlanReadback { .. }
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
        | ForgeControlRequest::ExecutionGet { .. }
        | ForgeControlRequest::VerificationProjection { .. }
        | ForgeControlRequest::ExecutionEvidenceInventory { .. }
        | ForgeControlRequest::ExecutionEvidenceRead { .. }
        | ForgeControlRequest::ExecutionGeneratedPackage { .. }
        | ForgeControlRequest::ExecutionGetEvidence { .. }
        | ForgeControlRequest::ExecutionGetAuthorized { .. }
        | ForgeControlRequest::ExecutionList { .. }
        | ForgeControlRequest::ExecutionOutputAppendBatch { .. }
        | ForgeControlRequest::ExecutionOutputRead { .. }
        | ForgeControlRequest::ExecutionOutputReadAuthorized { .. }
        | ForgeControlRequest::ExecutionReadAuthorized { .. }
        | ForgeControlRequest::GoalCreate { .. }
        | ForgeControlRequest::GoalMutation { .. }
        | ForgeControlRequest::GoalGet { .. }
        | ForgeControlRequest::GoalList { .. }
        | ForgeControlRequest::GoalReviseContract { .. }
        | ForgeControlRequest::GoalTransition { .. }
        | ForgeControlRequest::GoalReview { .. }
        | ForgeControlRequest::GoalComplete { .. }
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
        | ForgeControlRequest::DagRunPurge { .. }
        | ForgeControlRequest::RecoveryLeaseGet { .. }
        | ForgeControlRequest::RecoveryLeaseClaim { .. }
        | ForgeControlRequest::RecoveryLeaseRenew { .. }
        | ForgeControlRequest::RecoveryLeaseRelease { .. }
        | ForgeControlRequest::RecoveryMaintenanceRun { .. }
        | ForgeControlRequest::HomeTransferSource { .. }
        | ForgeControlRequest::RecoveryMaintenanceDurable { .. }
        | ForgeControlRequest::RecoveryMaintenanceGet { .. }
        | ForgeControlRequest::EnsureWorkspacePolicy { .. }
        | ForgeControlRequest::GetWorkspacePolicy { .. }
        | ForgeControlRequest::ReplaceWorkspacePolicy { .. }
        | ForgeControlRequest::WorkspaceQueueSettingsGet { .. }
        | ForgeControlRequest::WorkspaceQueueSettingsReplace { .. }
        | ForgeControlRequest::GoalDelete { .. }
        | ForgeControlRequest::GoalDeletePending { .. }
        | ForgeControlRequest::ApprovalCreate { .. }
        | ForgeControlRequest::ApprovalListPending { .. }
        | ForgeControlRequest::ApprovalGet { .. }
        | ForgeControlRequest::ApprovalGetWithGrant { .. }
        | ForgeControlRequest::ApprovalApproveOnce { .. }
        | ForgeControlRequest::ApprovalDecide { .. }
        | ForgeControlRequest::AutoApprovalScopeCreate { .. }
        | ForgeControlRequest::AutoApprovalScopeRevoke { .. }
        | ForgeControlRequest::AutoApprovalScopeGet { .. }
        | ForgeControlRequest::ApprovalGrantConsume { .. }
        | ForgeControlRequest::AutoApprovalConsume { .. }
        | ForgeControlRequest::DiffList { .. }
        | ForgeControlRequest::DiffRead { .. }
        | ForgeControlRequest::DiffDoctor { .. }
        | ForgeControlRequest::DiffRetentionPlan { .. }
        | ForgeControlRequest::DiffPurge { .. }
        | ForgeControlRequest::DiffArtifactDoctor { .. }
        | ForgeControlRequest::DeleteOrphanDiffArtifact { .. }
        | ForgeControlRequest::Shutdown { .. } => dispatch_supervisor_request(control, request),
        ForgeControlRequest::CloseActivity {
            scope,
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            response,
        } => {
            let result = runtime_timestamp_millis().and_then(|observed_at| {
                control.close_activity(
                    &scope,
                    activity_id,
                    runtime_instance_id,
                    expected_lease_revision,
                    observed_at,
                )
            });
            let _ignored = response.send(result);
        }
    }
}

pub(super) fn dispatch_supervisor_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        request @ (ForgeControlRequest::LocationList { .. }
        | ForgeControlRequest::LocationRemovalProbe { .. }
        | ForgeControlRequest::LocationRemove { .. }
        | ForgeControlRequest::WorkspaceList { .. }
        | ForgeControlRequest::WorkspaceDiscover { .. }
        | ForgeControlRequest::ResolveWorkspace { .. }
        | ForgeControlRequest::BootstrapActivity { .. }
        | ForgeControlRequest::RenewActivityLease { .. }
        | ForgeControlRequest::CloseActivity { .. }) => {
            dispatch_activity_request(control, request);
        }
        request @ ForgeControlRequest::RenewActivityLeaseBatch { .. } => {
            dispatch_renew_activity_lease_batch(control, request);
        }
        ForgeControlRequest::CloseOwnedActivityBatch {
            scope,
            commands,
            response,
        } => {
            let result = runtime_timestamp_millis().and_then(|observed_at| {
                let commands: Vec<_> = commands
                    .iter()
                    .map(|command| {
                        CloseActivity::new(
                            command.id(),
                            command.owner_id(),
                            command.expected_lease_revision(),
                            observed_at,
                        )
                    })
                    .collect();
                control.close_owned_activity_batch(&scope, &commands)
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::ReleaseActivityLease {
            scope,
            activity_id,
            runtime_instance_id,
            expected_lease_revision,
            response,
        } => {
            let result = runtime_timestamp_millis().and_then(|observed_at| {
                control.release_activity_lease(
                    &scope,
                    activity_id,
                    runtime_instance_id,
                    expected_lease_revision,
                    observed_at,
                )
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::ReleaseActivityLeaseBatch {
            scope,
            commands,
            response,
        } => {
            let result = runtime_timestamp_millis().and_then(|observed_at| {
                let commands: Vec<_> = commands
                    .iter()
                    .map(|command| {
                        ReleaseActivityLease::new(
                            command.id(),
                            command.owner_id(),
                            command.expected_lease_revision(),
                            observed_at,
                        )
                    })
                    .collect();
                control.release_activity_lease_batch(&scope, &commands)
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::Shutdown { .. } => {}
        request @ (ForgeControlRequest::ActivitySuccessorCreate { .. }
        | ForgeControlRequest::ActivitySuccessorGet { .. }) => {
            dispatch_request(control, request);
        }
        request => dispatch_effect_request(control, request),
    }
}

pub(super) fn dispatch_renew_activity_lease_batch(
    control: &ForgeControl,
    request: ForgeControlRequest,
) {
    if let ForgeControlRequest::RenewActivityLeaseBatch {
        scope,
        commands,
        response,
    } = request
    {
        let result = commands
            .iter()
            .map(rebase_renew_activity_lease)
            .collect::<Result<Vec<_>, _>>()
            .and_then(|commands| control.renew_activity_lease_batch(&scope, &commands));
        let _ignored = response.send(result);
    }
}

pub(super) fn dispatch_effect_request(control: &ForgeControl, request: ForgeControlRequest) {
    let Some(request) = dispatch_workspace_effect_request(control, request) else {
        return;
    };
    match request {
        request @ (ForgeControlRequest::EnsureWorkspacePolicy { .. }
        | ForgeControlRequest::GetWorkspacePolicy { .. }
        | ForgeControlRequest::ReplaceWorkspacePolicy { .. }
        | ForgeControlRequest::WorkspaceQueueSettingsGet { .. }
        | ForgeControlRequest::WorkspaceQueueSettingsReplace { .. }
        | ForgeControlRequest::GoalDelete { .. }
        | ForgeControlRequest::GoalDeletePending { .. }
        | ForgeControlRequest::ApprovalCreate { .. }
        | ForgeControlRequest::ApprovalListPending { .. }
        | ForgeControlRequest::ApprovalGet { .. }
        | ForgeControlRequest::ApprovalGetWithGrant { .. }
        | ForgeControlRequest::ApprovalApproveOnce { .. }
        | ForgeControlRequest::ApprovalDecide { .. }
        | ForgeControlRequest::AutoApprovalScopeCreate { .. }
        | ForgeControlRequest::AutoApprovalScopeRevoke { .. }
        | ForgeControlRequest::AutoApprovalScopeGet { .. }
        | ForgeControlRequest::ApprovalGrantConsume { .. }
        | ForgeControlRequest::AutoApprovalConsume { .. }) => {
            dispatch_approval_request(control, request);
        }
        request @ ForgeControlRequest::HomeTransferSource { .. } => {
            dispatch_home_transfer_source_request(control, request);
        }
        other => dispatch_effect_request_inner(control, other),
    }
}

pub(super) fn dispatch_effect_request_inner(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        request @ (ForgeControlRequest::ExecutionMarkRunning { .. }
        | ForgeControlRequest::ExecutionComplete { .. }
        | ForgeControlRequest::ExecutionJournalOutput { .. }
        | ForgeControlRequest::ExecutionJournalComplete { .. }
        | ForgeControlRequest::ExecutionJournalCompleteGenerated { .. }
        | ForgeControlRequest::ExecutionJournalFail { .. }
        | ForgeControlRequest::ExecutionJournalReconcileOutput { .. }
        | ForgeControlRequest::ExecutionJournalReconcileTerminal { .. }
        | ForgeControlRequest::ExecutionFail { .. }
        | ForgeControlRequest::ExecutionReconcile { .. }
        | ForgeControlRequest::ExecutionGet { .. }
        | ForgeControlRequest::VerificationProjection { .. }
        | ForgeControlRequest::ExecutionEvidenceInventory { .. }
        | ForgeControlRequest::ExecutionEvidenceRead { .. }
        | ForgeControlRequest::ExecutionGeneratedPackage { .. }
        | ForgeControlRequest::ExecutionGetEvidence { .. }
        | ForgeControlRequest::ExecutionGetAuthorized { .. }
        | ForgeControlRequest::ExecutionList { .. }
        | ForgeControlRequest::ExecutionOutputAppendBatch { .. }
        | ForgeControlRequest::ExecutionOutputRead { .. }
        | ForgeControlRequest::ExecutionOutputReadAuthorized { .. }
        | ForgeControlRequest::ExecutionReadAuthorized { .. }) => {
            dispatch_execution_request(control, request);
        }
        request @ (ForgeControlRequest::GoalCreate { .. }
        | ForgeControlRequest::GoalReviseContract { .. }
        | ForgeControlRequest::GoalGet { .. }
        | ForgeControlRequest::GoalList { .. }
        | ForgeControlRequest::GoalTransition { .. }
        | ForgeControlRequest::GoalReview { .. }
        | ForgeControlRequest::GoalComplete { .. }) => dispatch_goal_request(control, request),
        request @ (ForgeControlRequest::DagGetCurrent { .. }
        | ForgeControlRequest::DagGetRevision { .. }
        | ForgeControlRequest::DagNodeWorkspace { .. }
        | ForgeControlRequest::DagNodeCompletionReceiptGet { .. }
        | ForgeControlRequest::DagNodeCompletionReceiptRefsListCurrent { .. }
        | ForgeControlRequest::DagNodeAssignmentSnapshot { .. }
        | ForgeControlRequest::DagNodeStart { .. }
        | ForgeControlRequest::DagNodeSealCandidate { .. }
        | ForgeControlRequest::DagNodeComplete { .. }
        | ForgeControlRequest::LookupSealedDagNodeCandidateForExecution { .. }
        | ForgeControlRequest::PrepareSealedNodeProjectCommandVerification { .. }
        | ForgeControlRequest::DagNodeUpdate { .. }
        | ForgeControlRequest::DagSettle { .. }) => dispatch_dag_request(control, request),
        request @ (ForgeControlRequest::DagRunWorkspaceProvision { .. }
        | ForgeControlRequest::DagRunCandidateAdmit { .. }
        | ForgeControlRequest::DagRunCandidateSettle { .. }
        | ForgeControlRequest::DagRunCandidateAdmissionGet { .. }
        | ForgeControlRequest::DagRunWorkspaceGet { .. }
        | ForgeControlRequest::DagRunCandidateSettlementGet { .. }
        | ForgeControlRequest::DagRunMemberCapture { .. }
        | ForgeControlRequest::DagRunConverge { .. }
        | ForgeControlRequest::DagRunSettle { .. }
        | ForgeControlRequest::DagRunSettlementGet { .. }
        | ForgeControlRequest::DagRunPurge { .. }) => dispatch_dag_run_request(control, request),
        request @ (ForgeControlRequest::RecoveryLeaseGet { .. }
        | ForgeControlRequest::RecoveryLeaseClaim { .. }
        | ForgeControlRequest::RecoveryLeaseRenew { .. }
        | ForgeControlRequest::RecoveryLeaseRelease { .. }
        | ForgeControlRequest::RecoveryMaintenanceRun { .. }
        | ForgeControlRequest::RecoveryMaintenanceDurable { .. }
        | ForgeControlRequest::RecoveryMaintenanceGet { .. }) => {
            dispatch_recovery_request(control, request);
        }
        request @ (ForgeControlRequest::ApprovalCleanupPermitMint { .. }
        | ForgeControlRequest::ApprovalCleanupPrepare { .. }
        | ForgeControlRequest::ApprovalCleanupApply { .. }
        | ForgeControlRequest::ApprovalCleanupObserve { .. }) => {
            dispatch_approval_cleanup_request(control, request);
        }
        request @ (ForgeControlRequest::ApprovalExpiryPrepare { .. }
        | ForgeControlRequest::ApprovalExpiryApply { .. }
        | ForgeControlRequest::ApprovalExpiryObserve { .. }) => {
            dispatch_approval_expiry_request(control, request);
        }
        request @ (ForgeControlRequest::DiffList { .. }
        | ForgeControlRequest::DiffRead { .. }
        | ForgeControlRequest::DiffDoctor { .. }
        | ForgeControlRequest::DiffRetentionPlan { .. }
        | ForgeControlRequest::DiffPurge { .. }
        | ForgeControlRequest::DiffArtifactDoctor { .. }
        | ForgeControlRequest::DeleteOrphanDiffArtifact { .. }) => {
            dispatch_diff_request(control, request);
        }
        other => dispatch_agent_or_supervisor_request(control, other),
    }
}

pub(super) fn dispatch_agent_or_supervisor_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) {
    match request {
        request @ (ForgeControlRequest::AgentSessionOpen { .. }
        | ForgeControlRequest::AgentCoordinationView { .. }
        | ForgeControlRequest::AgentInboxList { .. }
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
        | ForgeControlRequest::AgentDepartureReconcile { .. }
        | ForgeControlRequest::AgentDepartureReconcileDestination { .. }
        | ForgeControlRequest::AgentDepartureReconciliationRead { .. }
        | ForgeControlRequest::AgentSessionProve { .. }
        | ForgeControlRequest::AgentSetFocus { .. }
        | ForgeControlRequest::AgentVerifyExecutionAuthority { .. }
        | ForgeControlRequest::AgentAssignmentMutate { .. }
        | ForgeControlRequest::AgentAssignmentMutateWithSourceClock { .. }
        | ForgeControlRequest::EvaluationEvidence { .. }
        | ForgeControlRequest::AgentAssignmentOfferSeal { .. }
        | ForgeControlRequest::AgentAssignmentOfferSealGet { .. }
        | ForgeControlRequest::AgentPublishWorkUpdate { .. }
        | ForgeControlRequest::AgentList { .. }
        | ForgeControlRequest::AgentAssignmentGet { .. }
        | ForgeControlRequest::AgentAssignmentList { .. }
        | ForgeControlRequest::AgentGetContext { .. }
        | ForgeControlRequest::WriterLeaseAcquire { .. }
        | ForgeControlRequest::WriterLeaseRenew { .. }
        | ForgeControlRequest::WriterLeaseRelease { .. }
        | ForgeControlRequest::WriterLeaseGet { .. }
        | ForgeControlRequest::WriterLeaseList { .. }
        | ForgeControlRequest::WriterLeaseRecoveryRelease { .. }
        | ForgeControlRequest::AgentDagPlanCommit { .. }
        | ForgeControlRequest::CoordinatorActor { .. }
        | ForgeControlRequest::CoordinatorGet { .. }
        | ForgeControlRequest::CoordinatorClaim { .. }
        | ForgeControlRequest::CoordinatorTransfer { .. }) => {
            dispatch_agent_request(control, request);
        }
        other => dispatch_supervisor_request(control, other),
    }
}

pub(super) fn dispatch_workspace_effect_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) -> Option<ForgeControlRequest> {
    match request {
        ForgeControlRequest::ListActivityProjections {
            scope,
            now,
            limit,
            response,
        } => {
            let _ignored = response.send(control.list_activity_projections(&scope, now, limit));
        }
        ForgeControlRequest::ObserveActivityLeases {
            scope,
            activity_ids,
            response,
        } => {
            let _ignored = response.send(control.observe_activity_leases(&scope, &activity_ids));
        }
        ForgeControlRequest::ListWorkspaceActivityProjections { request, response } => {
            let _ignored = response.send(control.list_workspace_activity_projections(&request));
        }
        ForgeControlRequest::ActivityRead { request, response } => {
            let _ignored = response.send(control.activity_read(&request));
        }
        ForgeControlRequest::ProjectCommandResolve {
            request,
            command_id,
            expected_fingerprint,
            execution_id,
            response,
        } => {
            let _ignored = response.send(control.project_command_execution_request_fenced(
                &request,
                &command_id,
                expected_fingerprint,
                execution_id,
            ));
        }
        ForgeControlRequest::ProjectCommandPrepareVerification {
            request,
            command_id,
            expected_fingerprint,
            execution_id,
            cancellation,
            response,
        } => {
            let _ignored = response.send(control.prepare_project_command_verification(
                &request,
                &command_id,
                expected_fingerprint,
                execution_id,
                &cancellation,
            ));
        }
        ForgeControlRequest::WorkspaceVerificationPrepare {
            scope,
            activity,
            input_id,
            cancellation,
            response,
        } => {
            let _ignored = response.send(control.prepare_workspace_verification_input(
                &scope,
                activity,
                input_id,
                &cancellation,
            ));
        }
        ForgeControlRequest::ProjectCommandList { request, response } => {
            let _ignored = response.send(control.project_command_list(&request));
        }
        other => return dispatch_file_effect_request(control, other),
    }
    None
}

pub(super) fn dispatch_file_effect_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) -> Option<ForgeControlRequest> {
    match request {
        ForgeControlRequest::GoalMutation { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.goal_mutation(&request, admitted_at));
            send_response(&response, result);
        }
        ForgeControlRequest::GoalMutationReadback { request, response } => {
            send_response(&response, control.goal_mutation_readback(&request));
        }
        ForgeControlRequest::DagPlanReadback { request, response } => {
            send_response(&response, control.dag_plan_readback(&request));
        }
        other => return Some(other),
    }
    None
}

pub(super) fn dispatch_binding_reserve(
    control: &ForgeControl,
    mut request: AgentBindingReserveRequest,
    response: &Response<forge_persistence::AgentBindingReservation>,
) {
    let result = runtime_timestamp_millis().and_then(|observed_at| {
        request.observed_at = observed_at;
        control.reserve_agent_binding(&request)
    });
    let _ignored = response.send(result);
}

pub(super) fn dispatch_operations_delegation(
    control: &ForgeControl,
    mut request: AgentOperationsDelegationRequest,
    response: &Response<forge_persistence::AgentOperationsDelegation>,
) {
    let result = runtime_timestamp_millis().and_then(|observed_at| {
        request.observed_at = observed_at;
        control.delegate_agent_operations(&request)
    });
    let _ignored = response.send(result);
}

pub(super) fn dispatch_binding_activation(
    control: &ForgeControl,
    mut request: AgentBindingActivateRequest,
    response: &Response<forge_persistence::AgentBindingActivation>,
) {
    let result = runtime_timestamp_millis().and_then(|observed_at| {
        request.observed_at = observed_at;
        control.activate_agent_binding(&request)
    });
    let _ignored = response.send(result);
}

#[allow(clippy::needless_pass_by_value)]
pub(super) fn dispatch_binding_rejection(
    control: &ForgeControl,
    request: AgentBindingRejectRequest,
    response: &Response<forge_persistence::AgentBindingRejectionOperation>,
) {
    let result = control.reject_agent_binding(&request);
    let _ignored = response.send(result);
}

pub(super) fn dispatch_binding_reserve_reference(
    control: &ForgeControl,
    mut request: AgentBindingReserveReferenceRequest,
    response: &Response<forge_persistence::AgentBindingReservation>,
) {
    let result = runtime_timestamp_millis().and_then(|observed_at| {
        request.observed_at = observed_at;
        control.reserve_agent_binding_ref(&request)
    });
    let _ignored = response.send(result);
}

pub(super) fn dispatch_operations_delegation_reference(
    control: &ForgeControl,
    mut request: AgentOperationsDelegateReferenceRequest,
    response: &Response<forge_persistence::AgentOperationsDelegation>,
) {
    let result = runtime_timestamp_millis().and_then(|observed_at| {
        request.observed_at = observed_at;
        control.delegate_agent_operations_ref(&request)
    });
    let _ignored = response.send(result);
}

pub(super) fn dispatch_binding_activation_reference(
    control: &ForgeControl,
    mut request: AgentBindingActivateReferenceRequest,
    response: &Response<forge_persistence::AgentBindingActivation>,
) {
    let result = runtime_timestamp_millis().and_then(|observed_at| {
        request.observed_at = observed_at;
        control.activate_agent_binding_ref(&request)
    });
    let _ignored = response.send(result);
}

pub(super) fn refresh_writer_lease_acquire(
    mut request: WriterLeaseAcquireRequest,
) -> Result<WriterLeaseAcquireRequest, ControlError> {
    let observed_at = runtime_timestamp_millis()?;
    request.command = request
        .command
        .with_observed_at(observed_at)
        .map_err(|error| ControlError::with_source(ControlErrorCode::InvalidInput, error))?;
    Ok(request)
}

pub(super) fn refresh_writer_lease_renew(
    mut request: WriterLeaseRenewRequest,
) -> Result<WriterLeaseRenewRequest, ControlError> {
    let observed_at = runtime_timestamp_millis()?;
    request.command = request
        .command
        .with_observed_at(observed_at)
        .map_err(|error| ControlError::with_source(ControlErrorCode::InvalidInput, error))?;
    Ok(request)
}

pub(super) fn refresh_writer_lease_release(
    mut request: WriterLeaseReleaseRequest,
) -> Result<WriterLeaseReleaseRequest, ControlError> {
    let observed_at = runtime_timestamp_millis()?;
    request.command = request.command.with_observed_at(observed_at);
    Ok(request)
}

pub(super) fn dispatch_delegated_operations_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) {
    match request {
        ForgeControlRequest::AgentBindingReserve { request, response } => {
            dispatch_binding_reserve(control, request, &response);
        }
        ForgeControlRequest::AgentBindingReserveReference { request, response } => {
            dispatch_binding_reserve_reference(control, request, &response);
        }
        ForgeControlRequest::AgentBindingReservationRead { request, response } => {
            let _ignored = response.send(control.agent_binding_reservation(&request));
        }
        ForgeControlRequest::AgentOperationsDelegation { request, response } => {
            dispatch_operations_delegation(control, request, &response);
        }
        ForgeControlRequest::AgentOperationsDelegationReference { request, response } => {
            dispatch_operations_delegation_reference(control, request, &response);
        }
        ForgeControlRequest::AgentOperationsDelegationRead { request, response } => {
            let _ignored = response.send(control.agent_operations_delegation(&request));
        }
        ForgeControlRequest::AgentBindingActivate { request, response } => {
            dispatch_binding_activation(control, request, &response);
        }
        ForgeControlRequest::AgentBindingActivateReference { request, response } => {
            dispatch_binding_activation_reference(control, request, &response);
        }
        ForgeControlRequest::AgentBindingActivationRead { request, response } => {
            let _ignored = response.send(control.agent_binding_activation(&request));
        }
        ForgeControlRequest::AgentBindingReject { request, response } => {
            dispatch_binding_rejection(control, request, &response);
        }
        ForgeControlRequest::AgentBindingRejectionRead { request, response } => {
            let _ignored = response.send(control.agent_binding_rejection(&request));
        }
        ForgeControlRequest::AgentDepartureReconcile { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.reconcile_agent_departure(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AgentDepartureReconcileDestination { request, response } => {
            let result = runtime_timestamp_millis().and_then(|admitted_at| {
                control.reconcile_agent_departure_destination(&request, admitted_at)
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AgentDepartureReconciliationRead { request, response } => {
            let _ignored = response.send(control.agent_departure_reconciliation(&request));
        }
        ForgeControlRequest::EffectFactOutboxRead { request, response } => {
            let _ignored = response.send(control.effect_fact_outbox(&request));
        }
        ForgeControlRequest::AgentOperationsFreeze { request, response } => {
            let _ignored = response.send(control.agent_operations_freeze(&request));
        }
        ForgeControlRequest::AgentOperationsFreezeRead { request, response } => {
            let _ignored = response.send(control.agent_operations_freeze_read(&request));
        }
        ForgeControlRequest::AgentOperationsExport { request, response } => {
            let _ignored = response.send(control.agent_operations_export(&request));
        }
        ForgeControlRequest::AgentOperationsFreezeRelease { request, response } => {
            let _ignored = response.send(control.agent_operations_freeze_release(&request));
        }
        _ => unreachable!("non-delegated request reached delegated dispatcher"),
    }
}

pub(super) fn dispatch_agent_read_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::AgentInboxList { request, response } => {
            let _ignored = response.send(control.agent_inbox_list(&request));
        }
        ForgeControlRequest::AgentAssignmentOfferSealGet { request, response } => {
            let _ignored = response.send(control.agent_assignment_offer_seal_get(&request));
        }
        ForgeControlRequest::AgentAssignmentGet { request, response } => {
            let _ignored = response.send(control.agent_assignment_get(&request));
        }
        ForgeControlRequest::AgentAssignmentList { request, response } => {
            let _ignored = response.send(control.agent_assignment_list(&request));
        }
        ForgeControlRequest::AgentCoordinationView { request, response } => {
            let _ignored = response.send(control.agent_coordination_view(&request));
        }
        ForgeControlRequest::AgentList { request, response } => {
            let _ignored = response.send(control.agent_list(&request));
        }
        ForgeControlRequest::AgentGetContext { request, response } => {
            let _ignored = response.send(control.agent_get_context(&request));
        }
        _ => unreachable!("non-read request reached Agent read dispatcher"),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn dispatch_agent_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::AgentAssignmentMutate { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.agent_assignment_mutate(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AgentAssignmentMutateWithSourceClock {
            request,
            service,
            response,
        } => {
            let result = runtime_timestamp_millis().and_then(|admitted_at| {
                control.agent_assignment_mutate_with_source_clock(
                    &request,
                    service,
                    admitted_at,
                    runtime_evaluation_clock_reading,
                )
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::EvaluationEvidence {
            request,
            service,
            response,
        } => {
            let result =
                control.evaluation_evidence(&request, service, runtime_evaluation_clock_reading);
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AgentAssignmentOfferSeal { request, response } => {
            let _ignored = response.send(control.agent_assignment_offer_seal(&request));
        }
        request @ (ForgeControlRequest::AgentAssignmentOfferSealGet { .. }
        | ForgeControlRequest::AgentInboxList { .. }
        | ForgeControlRequest::AgentAssignmentGet { .. }
        | ForgeControlRequest::AgentAssignmentList { .. }
        | ForgeControlRequest::AgentCoordinationView { .. }
        | ForgeControlRequest::AgentList { .. }
        | ForgeControlRequest::AgentGetContext { .. }) => {
            dispatch_agent_read_request(control, request);
        }
        ForgeControlRequest::AgentSessionOpen { request, response } => {
            let _ignored = response.send(control.agent_session_open(&request));
        }
        request @ (ForgeControlRequest::AgentBindingReserve { .. }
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
        | ForgeControlRequest::EffectFactOutboxRead { .. }) => {
            dispatch_delegated_operations_request(control, request);
        }
        ForgeControlRequest::AgentSessionResolve { request, response } => {
            let _ignored = response.send(control.agent_session_resolve(request));
        }
        ForgeControlRequest::AgentSessionProve { request, response } => {
            let _ignored = response.send(control.agent_session_prove(&request));
        }
        ForgeControlRequest::AgentSetFocus { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.agent_set_focus(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AgentVerifyExecutionAuthority { request, response } => {
            let _ignored = response.send(control.verify_agent_execution_authority(&request));
        }
        ForgeControlRequest::AgentPublishWorkUpdate { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.agent_publish_work_update(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::WriterLeaseAcquire { request, response } => {
            let result = refresh_writer_lease_acquire(request)
                .and_then(|request| control.writer_lease_acquire(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::WriterLeaseRenew { request, response } => {
            let result = refresh_writer_lease_renew(request)
                .and_then(|request| control.writer_lease_renew(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::WriterLeaseRelease { request, response } => {
            let result = refresh_writer_lease_release(request)
                .and_then(|request| control.writer_lease_release(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::WriterLeaseGet { request, response } => {
            let _ignored = response.send(control.writer_lease_get(&request));
        }
        ForgeControlRequest::WriterLeaseList { request, response } => {
            let _ignored = response.send(control.writer_lease_list(&request));
        }
        ForgeControlRequest::WriterLeaseRecoveryRelease { request, response } => {
            let _ignored = response.send(control.writer_lease_release_for_recovery(&request));
        }
        ForgeControlRequest::CoordinatorActor { request, response } => {
            let _ignored = response.send(control.activity_coordinator_actor(&request));
        }
        ForgeControlRequest::CoordinatorGet { request, response } => {
            let _ignored = response.send(control.activity_coordinator_get(&request));
        }
        ForgeControlRequest::CoordinatorClaim { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.activity_coordinator_claim(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::CoordinatorTransfer { request, response } => {
            let result = runtime_timestamp_millis().and_then(|admitted_at| {
                control.activity_coordinator_transfer(&request, admitted_at)
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AgentDagPlanCommit { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.agent_dag_plan_commit(&request, admitted_at));
            let _ignored = response.send(result);
        }
        other => dispatch_effect_request(control, other),
    }
}

pub(super) fn dispatch_execution_observation(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::ExecutionEvidenceInventory {
            scope,
            selection,
            limit,
            response,
        } => send_response(
            &response,
            control.execution_evidence_inventory(&scope, selection, limit),
        ),
        ForgeControlRequest::ExecutionEvidenceRead {
            scope,
            selection,
            id,
            cursor,
            max_bytes,
            max_events,
            response,
        } => send_response(
            &response,
            control.execution_evidence_read(&scope, selection, id, cursor, max_bytes, max_events),
        ),
        request => reject_queued_execution(request),
    }
}

pub(super) fn dispatch_execution_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::ExecutionJournalOutput {
            authority,
            events,
            response,
        } => {
            let _ignored =
                response.send(ForgeControl::execution_journal_output(&authority, &events));
        }
        ForgeControlRequest::ExecutionJournalComplete {
            authority,
            command,
            closure,
            response,
        } => {
            let result = ForgeControl::execution_journal_complete(&authority, &command, closure);
            if let Ok(ref record) = result {
                control.observe_completed_verification_execution(record);
            }
            let _ignored = response.send(result);
        }
        ForgeControlRequest::ExecutionJournalCompleteGenerated {
            authority,
            command,
            manifest,
            closure,
            response,
        } => {
            let _ignored = response.send(ForgeControl::execution_journal_complete_generated(
                &authority, &command, manifest, closure,
            ));
        }
        ForgeControlRequest::ExecutionJournalFail {
            authority,
            command,
            closure,
            response,
        } => {
            let _ignored = response.send(ForgeControl::execution_journal_fail(
                &authority, command, closure,
            ));
        }
        request @ (ForgeControlRequest::ExecutionJournalReconcileOutput { .. }
        | ForgeControlRequest::ExecutionJournalReconcileTerminal { .. }) => {
            dispatch_execution_journal_readback(request);
        }
        request => dispatch_scoped_execution_request(control, request),
    }
}

pub(super) fn dispatch_execution_journal_readback(request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::ExecutionJournalReconcileOutput {
            authority,
            before,
            events,
            response,
        } => {
            let _ignored = response.send(ForgeControl::execution_journal_reconcile_output(
                &authority, &before, &events,
            ));
        }
        ForgeControlRequest::ExecutionJournalReconcileTerminal {
            authority,
            before,
            command,
            closure,
            response,
        } => {
            let _ignored = response.send(ForgeControl::execution_journal_reconcile_terminal(
                &authority, &before, &command, closure,
            ));
        }
        request => reject_queued_execution(request),
    }
}

pub(super) fn dispatch_scoped_execution_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) {
    match request {
        ForgeControlRequest::ExecutionMarkRunning {
            scope,
            command,
            response,
        } => {
            let _ignored = response.send(control.execution_mark_running(&scope, command));
        }
        ForgeControlRequest::ExecutionComplete {
            scope,
            command,
            response,
        } => {
            let _ignored = response.send(control.execution_complete(&scope, &command));
        }
        ForgeControlRequest::ExecutionFail {
            scope,
            command,
            response,
        } => {
            let _ignored = response.send(control.execution_fail(&scope, command));
        }
        ForgeControlRequest::ExecutionReconcile {
            scope,
            observed_at,
            limit,
            response,
        } => {
            let _ignored =
                response.send(control.reconcile_interrupted_executions(&scope, observed_at, limit));
        }
        ForgeControlRequest::ExecutionGet {
            scope,
            id,
            response,
        } => {
            let _ignored = response.send(control.execution_get(&scope, id));
        }
        ForgeControlRequest::VerificationProjection { scope, response } => {
            let _ignored = response.send(control.verification_projection(&scope));
        }
        request @ (ForgeControlRequest::ExecutionEvidenceInventory { .. }
        | ForgeControlRequest::ExecutionEvidenceRead { .. }) => {
            dispatch_execution_observation(control, request);
        }
        ForgeControlRequest::ExecutionGeneratedPackage {
            scope,
            id,
            response,
        } => {
            let _ignored = response.send(control.execution_generated_package_manifest(&scope, id));
        }
        ForgeControlRequest::ExecutionGetEvidence {
            request,
            id,
            response,
        } => {
            let _ignored = response
                .send(control.execution_get_authorized_with_generated_package(&request, id));
        }
        ForgeControlRequest::ExecutionGetAuthorized {
            request,
            id,
            response,
        } => {
            let _ignored = response.send(control.execution_get_authorized(&request, id));
        }
        ForgeControlRequest::ExecutionList {
            scope,
            activity_id,
            limit,
            response,
        } => {
            let _ignored = response.send(control.execution_list(&scope, activity_id, limit));
        }
        other => dispatch_execution_output_request(control, other),
    }
}

pub(super) fn dispatch_execution_output_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) {
    match request {
        ForgeControlRequest::ExecutionOutputAppendBatch {
            scope,
            events,
            response,
        } => {
            let _ignored = response.send(control.execution_output_append_batch(&scope, &events));
        }
        ForgeControlRequest::ExecutionOutputRead {
            scope,
            cursor,
            max_bytes,
            max_events,
            response,
        } => {
            let _ignored =
                response.send(control.execution_output_read(&scope, cursor, max_bytes, max_events));
        }
        ForgeControlRequest::ExecutionOutputReadAuthorized {
            request,
            id,
            cursor,
            max_bytes,
            max_events,
            response,
        } => {
            let _ignored = response.send(
                control
                    .execution_output_read_authorized(&request, id, cursor, max_bytes, max_events),
            );
        }
        ForgeControlRequest::ExecutionReadAuthorized {
            request,
            id,
            cursor,
            max_bytes,
            max_events,
            response,
        } => {
            let _ignored = response.send(
                control.execution_read_authorized(&request, id, cursor, max_bytes, max_events),
            );
        }
        other => dispatch_supervisor_request(control, other),
    }
}

pub(super) fn dispatch_goal_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::GoalCreate {
            scope,
            actor,
            goal,
            response,
        } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.goal_create(&scope, actor, &goal, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::GoalGet {
            scope,
            activity_id,
            goal_id,
            response,
        } => {
            let _ignored = response.send(control.goal_get(&scope, activity_id, goal_id));
        }
        ForgeControlRequest::GoalList {
            scope,
            activity_id,
            limit,
            response,
        } => {
            let _ignored = response.send(control.goal_list(&scope, activity_id, limit));
        }
        ForgeControlRequest::GoalReviseContract { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.goal_revise_contract(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::GoalTransition { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.goal_transition(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::GoalReview {
            scope,
            activity_id,
            goal_id,
            response,
        } => {
            let _ignored = response.send(control.goal_review(&scope, activity_id, goal_id));
        }
        ForgeControlRequest::GoalComplete { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.goal_complete(&request, admitted_at));
            let _ignored = response.send(result);
        }
        other => dispatch_supervisor_request(control, other),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn dispatch_dag_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::DagGetCurrent {
            scope,
            goal_id,
            response,
        } => {
            let _ignored = response.send(control.dag_get_current(&scope, goal_id));
        }
        ForgeControlRequest::DagGetRevision {
            scope,
            goal_id,
            number,
            response,
        } => {
            let _ignored = response.send(control.dag_get_revision(&scope, goal_id, number));
        }
        ForgeControlRequest::DagNodeWorkspace {
            scope,
            goal_id,
            dag_revision,
            node_id,
            response,
        } => {
            let _ignored =
                response.send(control.dag_node_workspace(&scope, goal_id, dag_revision, node_id));
        }
        ForgeControlRequest::DagNodeAssignmentSnapshot {
            scope,
            node_scope,
            response,
        } => {
            let _ignored = response.send(control.dag_node_assignment_snapshot(&scope, node_scope));
        }
        ForgeControlRequest::DagNodeStart { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.dag_node_start(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::DagNodeSealCandidate { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.dag_node_seal_candidate(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::DagNodeComplete { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.dag_node_complete(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::LookupSealedDagNodeCandidateForExecution {
            scope,
            activity_id,
            node_attribution,
            execution_id,
            cancellation,
            response,
        } => {
            let result = runtime_timestamp_millis().and_then(|bound_at| {
                control.lookup_sealed_dag_node_candidate_for_execution(
                    &scope,
                    activity_id,
                    node_attribution,
                    execution_id,
                    bound_at,
                    &cancellation,
                )
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::PrepareSealedNodeProjectCommandVerification {
            scope,
            activity,
            execution_id,
            candidate_input,
            cancellation,
            response,
        } => {
            let _ignored = response.send(control.prepare_sealed_node_project_command_verification(
                &scope,
                activity,
                execution_id,
                *candidate_input,
                &cancellation,
            ));
        }
        ForgeControlRequest::DagNodeCompletionReceiptGet { request, response } => {
            let _ignored = response.send(control.dag_node_completion_receipt_get(&request));
        }
        ForgeControlRequest::DagNodeCompletionReceiptRefsListCurrent { request, response } => {
            let _ignored =
                response.send(control.dag_node_completion_receipt_refs_list_current(&request));
        }
        ForgeControlRequest::DagNodeUpdate { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.dag_node_update(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::DagSettle { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.dag_settle(&request, admitted_at));
            let _ignored = response.send(result);
        }
        other => dispatch_supervisor_request(control, other),
    }
}

pub(super) fn dispatch_dag_run_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::DagRunWorkspaceProvision { request, response } => {
            let _ignored = response.send(control.dag_run_workspace_provision(&request));
        }
        ForgeControlRequest::DagRunCandidateAdmit { request, response } => {
            let _ignored = response.send(control.dag_run_candidate_admit(&request));
        }
        ForgeControlRequest::DagRunCandidateAdmissionGet { request, response } => {
            let _ignored = response.send(control.dag_run_candidate_admission_get(&request));
        }
        ForgeControlRequest::DagRunCandidateSettle { request, response } => {
            let _ignored = response.send(control.dag_run_candidate_settle(&request));
        }
        ForgeControlRequest::DagRunCandidateSettlementGet { request, response } => {
            let _ignored = response.send(control.dag_run_candidate_settlement_get(&request));
        }
        ForgeControlRequest::DagRunWorkspaceGet { request, response } => {
            let _ignored = response.send(control.dag_run_workspace_get(&request));
        }
        ForgeControlRequest::DagRunMemberCapture { request, response } => {
            let _ignored = response.send(control.dag_run_member_capture(&request));
        }
        ForgeControlRequest::DagRunConverge { request, response } => {
            let _ignored = response.send(control.dag_run_converge(&request));
        }
        ForgeControlRequest::DagRunSettle { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|admitted_at| control.dag_run_settle(&request, admitted_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::DagRunSettlementGet { request, response } => {
            let _ignored = response.send(control.dag_run_settlement_get(&request));
        }
        ForgeControlRequest::DagRunPurge { request, response } => {
            let _ignored = response.send(control.dag_run_purge(&request));
        }
        other => dispatch_supervisor_request(control, other),
    }
}

pub(super) fn dispatch_recovery_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::RecoveryLeaseGet { scope, response } => {
            let _ignored = response.send(control.recovery_maintenance_lease(&scope));
        }
        ForgeControlRequest::RecoveryLeaseClaim {
            scope,
            command,
            response,
        } => {
            let result =
                control.claim_recovery_maintenance_lease_with_clock(&scope, &command, || {
                    runtime_timestamp_millis().map_err(|source| {
                        WorkspaceStoreError::RecoveryLeaseClockObservation {
                            source: Box::new(source),
                        }
                    })
                });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::RecoveryLeaseRenew {
            scope,
            command,
            response,
        } => {
            let result = rebase_renew_recovery_lease(command)
                .and_then(|command| control.renew_recovery_maintenance_lease(&scope, &command));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::RecoveryLeaseRelease {
            scope,
            command,
            response,
        } => {
            let result = rebase_release_recovery_lease(command)
                .and_then(|command| control.release_recovery_maintenance_lease(&scope, &command));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::RecoveryMaintenanceRun { request, response } => {
            let _ignored = response.send(control.run_recovery_maintenance(&request));
        }
        ForgeControlRequest::RecoveryMaintenanceDurable { request, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|now| control.run_durable_recovery_maintenance(&request, now));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::RecoveryMaintenanceGet {
            scope,
            request_id,
            request_digest,
            response,
        } => {
            let _ignored =
                response.send(control.recovery_maintenance_get(&scope, request_id, request_digest));
        }
        other => dispatch_supervisor_request(control, other),
    }
}

pub(super) fn dispatch_home_transfer_source_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) {
    if let ForgeControlRequest::HomeTransferSource { command, response } = request {
        let result = control.home_transfer_source(&command, || {
            runtime_timestamp_millis().map_err(|_| forge_persistence::HomeTransferStoreError::Clock)
        });
        let _ignored = response.send(result);
    }
}

pub(super) fn dispatch_approval_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::EnsureWorkspacePolicy { scope, response } => {
            let result = runtime_timestamp_millis()
                .and_then(|observed_at| control.ensure_workspace_policy(&scope, observed_at));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::GetWorkspacePolicy { scope, response } => {
            let _ignored = response.send(control.get_workspace_policy(&scope));
        }
        ForgeControlRequest::ReplaceWorkspacePolicy { request, response } => {
            let result = rebase_policy_request(request)
                .and_then(|request| control.replace_workspace_policy(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::WorkspaceQueueSettingsGet { scope, response } => {
            let _ignored = response.send(control.workspace_queue_settings(&scope));
        }
        ForgeControlRequest::WorkspaceQueueSettingsReplace {
            mut request,
            response,
        } => {
            let result = runtime_timestamp_millis().and_then(|observed_at| {
                request.observed_at = observed_at;
                control.replace_workspace_queue_settings(&request)
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::ApprovalCreate { request, response } => {
            let result = rebase_approval_create(request)
                .and_then(|request| control.create_pending_approval(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::ApprovalListPending {
            scope,
            limit,
            response,
        } => {
            let _ignored = response.send(control.list_pending_approvals(&scope, limit));
        }
        ForgeControlRequest::ApprovalGet {
            scope,
            approval_id,
            response,
        } => {
            let _ignored = response.send(control.approval_get(&scope, approval_id));
        }
        ForgeControlRequest::ApprovalGetWithGrant {
            scope,
            approval_id,
            response,
        } => {
            let _ignored = response.send(control.approval_get_with_grant(&scope, approval_id));
        }
        ForgeControlRequest::ApprovalApproveOnce { request, response } => {
            let result =
                rebase_approval_once(request).and_then(|request| control.approve_once(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::ApprovalDecide { request, response } => {
            let result = rebase_approval_decision(request)
                .and_then(|request| control.decide_pending_approval(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AutoApprovalScopeCreate { request, response } => {
            let result = rebase_auto_scope_create(request)
                .and_then(|request| control.create_auto_approval_scope(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AutoApprovalScopeRevoke { request, response } => {
            let result = rebase_auto_scope_revoke(request)
                .and_then(|request| control.revoke_auto_approval_scope(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AutoApprovalScopeGet {
            scope,
            id,
            response,
        } => {
            let _ignored = response.send(control.get_auto_approval_scope(&scope, id));
        }
        ForgeControlRequest::ApprovalGrantConsume { request, response } => {
            let result = rebase_grant_consume(request)
                .and_then(|request| control.consume_execution_grant(&request));
            let _ignored = response.send(result);
        }
        ForgeControlRequest::AutoApprovalConsume { request, response } => {
            let result = rebase_auto_approval_consume(request)
                .and_then(|request| control.consume_auto_approval(&request));
            let _ignored = response.send(result);
        }
        other => dispatch_supervisor_request(control, other),
    }
}

pub(super) fn dispatch_approval_cleanup_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) {
    match request {
        ForgeControlRequest::ApprovalCleanupPermitMint {
            owner,
            scope,
            selector,
            response,
        } => {
            let _ignored =
                response.send(control.mint_approval_cleanup_permit(owner, scope, selector));
        }
        ForgeControlRequest::ApprovalCleanupPrepare {
            permit,
            owner,
            selector,
            observed_at: _caller_observed_at,
            limit,
            response,
        } => {
            // Prepare owns the durable observation clock; the caller's value
            // is retained only as an untrusted request field.
            let result = runtime_timestamp_millis().and_then(|observed_at| {
                ForgeControl::prepare_approval_cleanup_plan(
                    &permit,
                    owner,
                    selector,
                    observed_at,
                    limit,
                )
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::ApprovalCleanupApply {
            owner,
            plan,
            attempt,
            response,
        } => {
            let result = ForgeControl::apply_approval_cleanup_plan(owner, &plan, attempt);
            let _ignored = response.send(result);
        }
        ForgeControlRequest::ApprovalCleanupObserve {
            owner,
            plan,
            response,
        } => {
            let result = ForgeControl::observe_approval_cleanup_plan(owner, &plan);
            let _ignored = response.send(result);
        }
        other => dispatch_approval_request(control, other),
    }
}

pub(super) fn dispatch_approval_expiry_request(
    control: &ForgeControl,
    request: ForgeControlRequest,
) {
    match request {
        ForgeControlRequest::ApprovalExpiryPrepare {
            scope,
            observed_at: _caller_observed_at,
            limit,
            response,
        } => {
            // Expiry preparation owns its observation clock in the worker.
            let result = runtime_timestamp_millis().and_then(|observed_at| {
                control.prepare_approval_expiry_plan(&scope, observed_at, limit)
            });
            let _ignored = response.send(result);
        }
        ForgeControlRequest::ApprovalExpiryApply {
            plan,
            attempt,
            response,
        } => {
            let _ignored = response.send(control.apply_approval_expiry_plan(&plan, attempt));
        }
        ForgeControlRequest::ApprovalExpiryObserve { plan, response } => {
            let _ignored = response.send(ForgeControl::observe_approval_expiry_plan(&plan));
        }
        other => dispatch_approval_request(control, other),
    }
}

pub(super) fn dispatch_diff_request(control: &ForgeControl, request: ForgeControlRequest) {
    match request {
        ForgeControlRequest::DiffList { request, response } => {
            dispatch_diff_list(control, &request, &response);
        }
        ForgeControlRequest::DiffRead { request, response } => {
            dispatch_diff_read(control, &request, &response);
        }
        ForgeControlRequest::DiffDoctor { request, response } => {
            dispatch_diff_doctor(control, &request, &response);
        }
        ForgeControlRequest::DiffRetentionPlan { request, response } => {
            dispatch_diff_retention_plan(control, &request, &response);
        }
        ForgeControlRequest::DiffPurge { request, response } => {
            dispatch_diff_purge(control, request, &response);
        }
        ForgeControlRequest::DiffArtifactDoctor { request, response } => {
            dispatch_diff_artifact_doctor(control, &request, &response);
        }
        ForgeControlRequest::DeleteOrphanDiffArtifact { request, response } => {
            dispatch_delete_orphan_diff_artifact(control, &request, &response);
        }
        other => dispatch_supervisor_request(control, other),
    }
}

pub(super) fn dispatch_diff_list(
    control: &ForgeControl,
    request: &DiffListRequest,
    response: &Response<DiffListResult>,
) {
    let _ignored = response.send(control.diff_list(request));
}

pub(super) fn dispatch_diff_read(
    control: &ForgeControl,
    request: &DiffReadRequest,
    response: &Response<DiffReadResult>,
) {
    let _ignored = response.send(control.diff_read(request));
}

pub(super) fn dispatch_diff_doctor(
    control: &ForgeControl,
    request: &DiffDoctorRequest,
    response: &Response<DiffDoctorResult>,
) {
    let _ignored = response.send(control.diff_doctor(request));
}

pub(super) fn dispatch_diff_retention_plan(
    control: &ForgeControl,
    request: &DiffRetentionPlanRequest,
    response: &Response<DiffRetentionPlanResult>,
) {
    let _ignored = response.send(control.plan_diff_retention(request));
}

pub(super) fn dispatch_diff_purge(
    control: &ForgeControl,
    mut request: DiffPurgeRequest,
    response: &Response<DiffPurgeResult>,
) {
    let result = runtime_timestamp_millis().and_then(|observed_at| {
        request.observed_at = observed_at;
        control.purge_diff(&request)
    });
    let _ignored = response.send(result);
}

pub(super) fn dispatch_diff_artifact_doctor(
    control: &ForgeControl,
    request: &DiffArtifactDoctorRequest,
    response: &Response<DiffArtifactDoctorResult>,
) {
    let _ignored = response.send(control.diff_artifact_doctor(request));
}

pub(super) fn dispatch_delete_orphan_diff_artifact(
    control: &ForgeControl,
    request: &DeleteOrphanDiffArtifactRequest,
    response: &Response<DeleteOrphanDiffArtifactResult>,
) {
    let _ignored = response.send(control.delete_orphan_diff_artifact(request));
}

pub(super) fn rebase_policy_request(
    mut request: WorkspacePolicyReplaceRequest,
) -> Result<WorkspacePolicyReplaceRequest, ControlError> {
    request.observed_at = runtime_timestamp_millis()?;
    Ok(request)
}

pub(super) fn rebase_approval_create(
    mut request: ApprovalCreateRequest,
) -> Result<ApprovalCreateRequest, ControlError> {
    let (observed_at, expires_at) =
        approval_window(request.activity.observed_at, request.expires_at)?;
    request.activity.observed_at = observed_at;
    request.expires_at = expires_at;
    Ok(request)
}

pub(super) fn rebase_approval_once(
    mut request: ApprovalOnceRequest,
) -> Result<ApprovalOnceRequest, ControlError> {
    let (observed_at, grant_expires_at) =
        approval_window(request.observed_at, request.grant_expires_at)?;
    request.observed_at = observed_at;
    request.grant_expires_at = grant_expires_at;
    Ok(request)
}

pub(super) fn rebase_approval_decision(
    mut request: ApprovalDecisionRequest,
) -> Result<ApprovalDecisionRequest, ControlError> {
    request.observed_at = runtime_timestamp_millis()?;
    Ok(request)
}

pub(super) fn rebase_auto_scope_create(
    request: AutoApprovalScopeCreateRequest,
) -> Result<AutoApprovalScopeCreateRequest, ControlError> {
    let (created_at, expires_at) =
        approval_window(request.created_at, request.auto_scope.expires_at())?;
    let auto_scope = AutoApprovalScope::from_parts(
        request.auto_scope.id(),
        request.auto_scope.workspace_id(),
        request.auto_scope.activity_id(),
        request.auto_scope.action(),
        request.auto_scope.permission_ceiling(),
        request.auto_scope.policy_revision(),
        expires_at,
        request.auto_scope.max_uses(),
        request.auto_scope.used_count(),
        request.auto_scope.state(),
        request.auto_scope.revision(),
    )
    .map_err(|error| ControlError::with_source(ControlErrorCode::InvalidInput, error))?;
    Ok(AutoApprovalScopeCreateRequest {
        scope: request.scope,
        auto_scope,
        created_at,
    })
}

pub(super) fn rebase_auto_scope_revoke(
    mut request: AutoApprovalScopeRevokeRequest,
) -> Result<AutoApprovalScopeRevokeRequest, ControlError> {
    request.observed_at = runtime_timestamp_millis()?;
    Ok(request)
}

pub(super) fn rebase_grant_consume(
    mut request: ApprovalGrantConsumeRequest,
) -> Result<ApprovalGrantConsumeRequest, ControlError> {
    let observed_at = runtime_timestamp_millis()?;
    request.activity.observed_at = observed_at;
    request.begin = request.begin.with_observed_at(observed_at);
    Ok(request)
}

pub(super) fn rebase_auto_approval_consume(
    mut request: AutoApprovalConsumeRequest,
) -> Result<AutoApprovalConsumeRequest, ControlError> {
    let observed_at = runtime_timestamp_millis()?;
    request.activity.observed_at = observed_at;
    request.begin = request.begin.with_observed_at(observed_at);
    Ok(request)
}

pub(super) fn approval_window(
    proposed_at: TimestampMillis,
    proposed_expiry: TimestampMillis,
) -> Result<(TimestampMillis, TimestampMillis), ControlError> {
    let duration = proposed_expiry
        .get()
        .checked_sub(proposed_at.get())
        .filter(|duration| {
            (MIN_APPROVAL_WINDOW_MILLIS..=MAX_APPROVAL_WINDOW_MILLIS).contains(duration)
        })
        .ok_or_else(|| ControlError::new(ControlErrorCode::InvalidInput))?;
    let observed_at = runtime_timestamp_millis()?;
    let expires_at = observed_at
        .get()
        .checked_add(duration)
        .and_then(|value| TimestampMillis::new(value).ok())
        .ok_or_else(|| ControlError::new(ControlErrorCode::InvalidInput))?;
    Ok((observed_at, expires_at))
}

pub(crate) fn runtime_timestamp_millis() -> Result<TimestampMillis, ControlError> {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| ControlError::with_source(ControlErrorCode::Internal, error))?;
    let millis = i64::try_from(duration.as_millis())
        .map_err(|error| ControlError::with_source(ControlErrorCode::Internal, error))?;
    TimestampMillis::new(millis)
        .map_err(|error| ControlError::with_source(ControlErrorCode::Internal, error))
}

/// Trusted evaluation source clock. This function is passed by the worker as
/// a sampler; persistence invokes it only after taking its IMMEDIATE
/// transaction and validating the exact source transition.
pub(super) fn runtime_evaluation_clock_reading() -> EvaluationClockReading {
    let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return EvaluationClockReading::Unknown;
    };
    let Ok(millis) = i64::try_from(duration.as_millis()) else {
        return EvaluationClockReading::Unknown;
    };
    match TimestampMillis::new(millis) {
        Ok(timestamp) => EvaluationClockReading::Trusted(timestamp),
        Err(_) => EvaluationClockReading::Unknown,
    }
}

pub(super) fn runtime_lease_window(
    requested_at: TimestampMillis,
    requested_until: TimestampMillis,
) -> Result<(TimestampMillis, TimestampMillis), ControlError> {
    let duration = requested_until
        .get()
        .checked_sub(requested_at.get())
        .filter(|duration| *duration > 0)
        .ok_or_else(|| ControlError::new(ControlErrorCode::InvalidInput))?;
    let observed_at = runtime_timestamp_millis()?;
    let lease_until = observed_at
        .get()
        .checked_add(duration)
        .ok_or_else(|| ControlError::new(ControlErrorCode::InvalidInput))?;
    let lease_until = TimestampMillis::new(lease_until)
        .map_err(|error| ControlError::with_source(ControlErrorCode::InvalidInput, error))?;
    Ok((observed_at, lease_until))
}

pub(super) fn rebase_renew_activity_lease(
    command: &RenewActivityLease,
) -> Result<RenewActivityLease, ControlError> {
    let (observed_at, lease_until) =
        runtime_lease_window(command.observed_at(), command.lease_until())?;
    Ok(RenewActivityLease::new(
        command.id(),
        command.owner_id(),
        command.expected_lease_revision(),
        lease_until,
        observed_at,
    ))
}

pub(super) fn recovery_lease_duration(
    requested_at: TimestampMillis,
    requested_until: TimestampMillis,
) -> Result<RecoveryLeaseDurationMillis, ControlError> {
    let duration = requested_until
        .get()
        .checked_sub(requested_at.get())
        .ok_or_else(|| ControlError::new(ControlErrorCode::InvalidInput))?;
    RecoveryLeaseDurationMillis::new(duration)
        .map_err(|error| ControlError::with_source(ControlErrorCode::InvalidInput, error))
}

pub(super) fn rebase_renew_recovery_lease(
    command: RenewRecoveryLease,
) -> Result<RenewRecoveryLease, ControlError> {
    let duration = recovery_lease_duration(command.observed_at(), command.lease_until())?;
    let observed_at = runtime_timestamp_millis()?;
    RenewRecoveryLease::new(
        command.workspace_id(),
        command.owner_id(),
        command.expected_epoch(),
        command.expected_revision(),
        duration,
        observed_at,
    )
    .map_err(|error| ControlError::with_source(ControlErrorCode::InvalidInput, error))
}

pub(super) fn rebase_release_recovery_lease(
    command: ReleaseRecoveryLease,
) -> Result<ReleaseRecoveryLease, ControlError> {
    Ok(ReleaseRecoveryLease::new(
        command.workspace_id(),
        command.owner_id(),
        command.expected_epoch(),
        command.expected_revision(),
        runtime_timestamp_millis()?,
    ))
}

pub(super) fn close_owned_activities(
    control: &ForgeControl,
    owned_activities: Vec<OwnedActivityLease>,
) -> ShutdownReport {
    let mut report = ShutdownReport {
        attempted: owned_activities.len(),
        ..ShutdownReport::empty()
    };
    report.failures.reserve(owned_activities.len());
    let observed_at = match runtime_timestamp_millis() {
        Ok(observed_at) => observed_at,
        Err(error) => {
            report.failures.resize(owned_activities.len(), error.view());
            return report;
        }
    };
    for owned in owned_activities {
        match control.close_activity(
            owned.scope(),
            owned.activity_id(),
            owned.runtime_instance_id(),
            owned.expected_lease_revision(),
            observed_at,
        ) {
            Ok(result) if result.is_committed_but_unconfirmed() => {
                report.committed_but_unconfirmed += 1;
                report.failures.push(ControlError::committed().view());
            }
            Ok(_) => report.closed += 1,
            Err(error) => report.failures.push(error.view()),
        }
    }
    report
}
