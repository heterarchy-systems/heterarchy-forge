use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, atomic::AtomicBool, mpsc};
use std::thread;

use forge_domain::{
    ActivityId, AgentInstanceId, AgentInstanceRevision, AgentSessionId, ApprovalRequestId,
    EstablishWorkspace, ExecutionActionClass, ExecutionAttribution, ExecutionCommandId,
    ExecutionId, ExecutionLimits, ExecutionListLimit, ExecutionOutputLimit, ExecutionPermissions,
    ExecutionProgram, ExecutionRequest, ExecutionRequestDigest, ExecutionTimeoutMillis,
    FileContentHash, GoalId, GoalNodeAttribution, GoalRevision, LocationId, LocationRevision,
    PolicyRevision, ProjectCommandCatalogFingerprint, ProjectCommandClass, ProjectCommandEvidence,
    RegisteredApprovalRequest, RequestedExecutionPermissions, TimestampMillis, WorkspaceId,
    WorkspaceRevision, WorkspaceRoot,
};
use forge_persistence::{
    ApprovalCleanupApplyOutcome, ApprovalCleanupAttemptId, GlobalRegistry, WorkspaceStore,
};
use forge_workspace::{LocationService, WorkspaceLocator, WorkspaceStateLayout};
use uuid::Uuid;

use super::{
    ApprovalAgentBindingDigest, ExecutionAuthorizationRequest, ForgeApprovalCoordinatorError,
    ForgeExecutionCoordinatorError, SubmitExecutionForApproval, execution_request_digest,
    pending_approval_matches_submission,
};
use crate::worker::ForgeControlRequest;
use crate::{
    AgentExecutionAuthorityRequest, ControlClientError, ControlError, ControlErrorCode,
    ControlErrorDetails, ForgeControl, ForgeControlClient, ForgeExecutionCoordinator,
    ResolvedWorkspaceScope,
};

fn id(value: u128) -> Uuid {
    Uuid::from_u128(value)
}

struct ExpiryRuntimeFixture {
    root: PathBuf,
    workspace_root: PathBuf,
    scope: ResolvedWorkspaceScope,
    expired_id: ApprovalRequestId,
    active_id: ApprovalRequestId,
    control: Option<ForgeControl>,
}

impl ExpiryRuntimeFixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("forge-coordinator-expiry-{}", Uuid::now_v7()));
        fs::create_dir_all(&root)?;
        let location_root = root.join("location");
        let workspace_root = location_root.join("workspace");
        fs::create_dir_all(&workspace_root)?;
        let registry_path = root.join("registry.sqlite3");
        let location_id = LocationId::from_uuid(id(0xE201));
        let mut locations = LocationService::new(GlobalRegistry::open(&registry_path)?);
        let location = locations.register_selected_path(
            location_id,
            "Coordinator expiry fixture",
            &location_root,
            TimestampMillis::new(1)?,
        )?;
        let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
        let workspace_id = WorkspaceId::from_uuid(id(0xE202));
        let establish = EstablishWorkspace::new(
            workspace_id,
            location.id(),
            WorkspaceRoot::from_canonical(workspace_root.clone())?,
            layout.root_fingerprint()?,
            TimestampMillis::new(2)?,
        );
        let mut store = WorkspaceStore::open(&layout, &establish)?;
        let activity_id = ActivityId::from_uuid(id(0xE203));
        let _activity = store.create_activity(&forge_domain::CreateActivity::new(
            activity_id,
            workspace_id,
            WorkspaceRevision::INITIAL,
            TimestampMillis::new(3)?,
        ))?;
        let policy = store.ensure_workspace_policy(TimestampMillis::new(4)?)?;
        let expired_id = ApprovalRequestId::from_uuid(id(0xE204));
        let active_id = ApprovalRequestId::from_uuid(id(0xE205));
        for (approval_id, execution_id, expires_at) in
            [(expired_id, 0xE206, 10_i64), (active_id, 0xE207, 100_i64)]
        {
            let authorization = ExecutionAuthorizationRequest::new(
                ExecutionId::from_uuid(id(execution_id)),
                workspace_id,
                activity_id,
                ExecutionRequestDigest::from_bytes([u8::try_from(expires_at)?; 32]),
                ExecutionActionClass::DirectStructured,
                RequestedExecutionPermissions::new(ExecutionPermissions::new(true, false, false)),
            );
            let request = RegisteredApprovalRequest::pending(
                approval_id,
                authorization,
                policy.revision(),
                TimestampMillis::new(5)?,
                TimestampMillis::new(expires_at)?,
            )?;
            let _inserted = store.insert_pending_approval(&request)?;
        }
        drop(store);
        drop(locations);
        let control = ForgeControl::for_test(GlobalRegistry::open(&registry_path)?);
        let locator = control
            .workspace_discover(location.id(), location.revision())?
            .into_iter()
            .find(|entry| entry.display_name() == "workspace")
            .ok_or("expiry fixture Workspace was not discovered")?
            .locator()
            .clone();
        let scope = control.resolve_workspace(location.id(), location.revision(), &locator)?;
        Ok(Self {
            root,
            workspace_root,
            scope,
            expired_id,
            active_id,
            control: Some(control),
        })
    }

    fn read_states(
        &self,
    ) -> Result<
        (
            forge_domain::ApprovalRequestState,
            forge_domain::ApprovalRequestState,
        ),
        Box<dyn std::error::Error>,
    > {
        let layout = WorkspaceStateLayout::inspect_existing(&self.workspace_root)?
            .ok_or("expiry fixture layout disappeared")?;
        let store = WorkspaceStore::open_existing(&layout)?;
        let expired = store
            .get_approval_request(self.expired_id)?
            .ok_or("expired approval disappeared")?;
        let active = store
            .get_approval_request(self.active_id)?
            .ok_or("active approval disappeared")?;
        Ok((expired.state(), active.state()))
    }

    fn read_approval(
        &self,
        approval_id: ApprovalRequestId,
    ) -> Result<RegisteredApprovalRequest, Box<dyn std::error::Error>> {
        let layout = WorkspaceStateLayout::inspect_existing(&self.workspace_root)?
            .ok_or("expiry fixture layout disappeared")?;
        let store = WorkspaceStore::open_existing(&layout)?;
        store
            .get_approval_request(approval_id)?
            .ok_or_else(|| "approval row disappeared".into())
    }

    fn finish(self) -> Result<(), Box<dyn std::error::Error>> {
        drop(self.control);
        fs::remove_dir_all(self.root)?;
        Ok(())
    }
}

fn spawn_expiry_rejection_handler(
    requests: mpsc::Receiver<ForgeControlRequest>,
    real_control: ForgeControl,
    plan_b: crate::approval_expiry::ApprovalExpiryPlan,
    outcome_sender: mpsc::SyncSender<ApprovalCleanupApplyOutcome>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut prepare_count = 0_u8;
        while let Ok(request) = requests.recv() {
            match request {
                ForgeControlRequest::ApprovalExpiryPrepare {
                    scope: request_scope,
                    limit,
                    response,
                    ..
                } => {
                    prepare_count = prepare_count.saturating_add(1);
                    let result = if prepare_count == 1 {
                        Ok(plan_b.clone())
                    } else {
                        match TimestampMillis::new(22) {
                            Ok(observed_at) => real_control.prepare_approval_expiry_plan(
                                &request_scope,
                                observed_at,
                                limit,
                            ),
                            Err(_) => Err(ControlError::new(ControlErrorCode::Internal)),
                        }
                    };
                    let _ignored = response.send(result);
                }
                ForgeControlRequest::ApprovalExpiryApply {
                    plan,
                    attempt,
                    response,
                } => {
                    let result = real_control.apply_approval_expiry_plan(&plan, attempt);
                    if let Ok(outcome) = &result {
                        let _ignored = outcome_sender.send(outcome.clone());
                    }
                    let _ignored = response.send(result);
                }
                ForgeControlRequest::ApprovalExpiryObserve { plan, response } => {
                    let _ignored = response.send(ForgeControl::observe_approval_expiry_plan(&plan));
                }
                ForgeControlRequest::ApprovalListPending {
                    scope: request_scope,
                    limit,
                    response,
                } => {
                    let _ignored =
                        response.send(real_control.list_pending_approvals(&request_scope, limit));
                }
                _ => {}
            }
        }
    })
}

#[test]
fn expiry_runtime_retires_real_matching_rejection_and_recaptures_without_admin_owner()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = ExpiryRuntimeFixture::new()?;
    let limit = ExecutionListLimit::DEFAULT;
    let expired_before = fixture.read_approval(fixture.expired_id)?;
    let active_before = fixture.read_approval(fixture.active_id)?;
    assert_eq!(
        expired_before.revision(),
        forge_domain::ApprovalRevision::INITIAL
    );
    assert_eq!(expired_before.decided_at(), None);
    assert_eq!(expired_before.expires_at(), TimestampMillis::new(10)?);
    let plan_b = {
        let control = fixture.control.as_ref().ok_or("fixture control missing")?;
        let plan_a = control.prepare_approval_expiry_plan(
            &fixture.scope,
            TimestampMillis::new(20)?,
            limit,
        )?;
        let plan_b = control.prepare_approval_expiry_plan(
            &fixture.scope,
            TimestampMillis::new(21)?,
            limit,
        )?;
        assert!(matches!(
            control.apply_approval_expiry_plan(
                &plan_a,
                ApprovalCleanupAttemptId::from_uuid(Uuid::now_v7()),
            )?,
            ApprovalCleanupApplyOutcome::Applied(_)
        ));
        let expired = fixture.read_approval(fixture.expired_id)?;
        assert_eq!(expired.state(), forge_domain::ApprovalRequestState::Expired);
        assert_eq!(expired.revision(), forge_domain::ApprovalRevision::new(2)?);
        assert_eq!(expired.decided_at(), Some(TimestampMillis::new(20)?));
        plan_b
    };

    let (control_client, requests) = ForgeControlClient::journal_test_channel(16);
    let scope = fixture.scope.clone();
    let real_control = fixture.control.take().ok_or("fixture control missing")?;
    let (outcome_sender, outcome_receiver) = mpsc::sync_channel(1);
    let handler = spawn_expiry_rejection_handler(requests, real_control, plan_b, outcome_sender);
    let (dummy_control, _dummy_requests) = ForgeControlClient::journal_test_channel(1);
    let mut execution = ForgeExecutionCoordinator::start(dummy_control, 1)?;
    let (runtime_sender, runtime_receiver) = mpsc::sync_channel(1);
    let mut runtime = super::ApprovalRuntime::new(
        control_client,
        execution.client(),
        runtime_receiver,
        Arc::new(AtomicBool::new(true)),
    );
    let records = runtime.list_pending(&scope)?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].approval_id(), fixture.active_id);
    assert!(runtime.known_scopes.is_empty());
    assert!(runtime.cleanup_permits.is_empty());
    assert!(runtime.pending_cleanup.is_empty());
    assert!(runtime.pending_expiry.is_empty());
    assert!(matches!(
        outcome_receiver.recv()?,
        ApprovalCleanupApplyOutcome::RejectedBeforeWrite(_)
    ));
    assert_eq!(
        fixture.read_states()?,
        (
            forge_domain::ApprovalRequestState::Expired,
            forge_domain::ApprovalRequestState::Pending,
        )
    );
    assert_eq!(fixture.read_approval(fixture.active_id)?, active_before);
    drop(runtime_sender);
    drop(runtime);
    handler.join().map_err(|_| "expiry handler panicked")?;
    let _ = execution.shutdown()?;
    fixture.finish()
}

#[test]
fn expiry_runtime_observes_real_apply_after_response_drop() -> Result<(), Box<dyn std::error::Error>>
{
    let mut fixture = ExpiryRuntimeFixture::new()?;
    let active_before = fixture.read_approval(fixture.active_id)?;
    let scope = fixture.scope.clone();
    let real_control = fixture.control.take().ok_or("fixture control missing")?;
    let (control_client, requests) = ForgeControlClient::journal_test_channel(16);
    let (applied_sender, applied_receiver) = mpsc::sync_channel(1);
    let handler = thread::spawn(move || {
        while let Ok(request) = requests.recv() {
            match request {
                ForgeControlRequest::ApprovalExpiryPrepare {
                    scope: request_scope,
                    limit,
                    response,
                    ..
                } => {
                    let result = match TimestampMillis::new(20) {
                        Ok(observed_at) => real_control.prepare_approval_expiry_plan(
                            &request_scope,
                            observed_at,
                            limit,
                        ),
                        Err(_) => Err(ControlError::new(ControlErrorCode::Internal)),
                    };
                    let _ignored = response.send(result);
                }
                ForgeControlRequest::ApprovalExpiryApply {
                    plan,
                    attempt,
                    response,
                } => {
                    let result = real_control.apply_approval_expiry_plan(&plan, attempt);
                    if let Ok(ApprovalCleanupApplyOutcome::Applied(_)) = &result {
                        let _ignored = applied_sender.send(());
                    }
                    drop(response);
                }
                ForgeControlRequest::ApprovalExpiryObserve { plan, response } => {
                    let result = ForgeControl::observe_approval_expiry_plan(&plan);
                    let _ignored = response.send(result);
                }
                ForgeControlRequest::ApprovalListPending {
                    scope: request_scope,
                    limit,
                    response,
                } => {
                    let _ignored =
                        response.send(real_control.list_pending_approvals(&request_scope, limit));
                }
                _ => {}
            }
        }
    });
    let (dummy_control, _dummy_requests) = ForgeControlClient::journal_test_channel(1);
    let mut execution = ForgeExecutionCoordinator::start(dummy_control, 1)?;
    let (runtime_sender, runtime_receiver) = mpsc::sync_channel(1);
    let mut runtime = super::ApprovalRuntime::new(
        control_client,
        execution.client(),
        runtime_receiver,
        Arc::new(AtomicBool::new(true)),
    );
    let records = runtime.list_pending(&scope)?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].approval_id(), fixture.active_id);
    assert!(!records[0].actionable());
    applied_receiver.recv()?;
    assert!(runtime.known_scopes.is_empty());
    assert!(runtime.cleanup_permits.is_empty());
    assert!(runtime.pending_expiry.is_empty());
    assert_eq!(
        fixture.read_states()?,
        (
            forge_domain::ApprovalRequestState::Expired,
            forge_domain::ApprovalRequestState::Pending,
        )
    );
    let expired = fixture.read_approval(fixture.expired_id)?;
    assert_eq!(expired.revision(), forge_domain::ApprovalRevision::new(2)?);
    assert_eq!(expired.decided_at(), Some(TimestampMillis::new(20)?));
    assert_eq!(fixture.read_approval(fixture.active_id)?, active_before);
    drop(runtime_sender);
    drop(runtime);
    handler.join().map_err(|_| "expiry drop handler panicked")?;
    let _ = execution.shutdown()?;
    fixture.finish()
}

#[test]
fn cleanup_reply_loss_requires_readback_before_reusing_plan() {
    assert!(super::cleanup_control_error_requires_readback(
        &ControlClientError::ResponseDropped
    ));
    assert!(super::cleanup_control_error_requires_readback(
        &ControlClientError::Service(ControlError::committed())
    ));
    assert!(!super::cleanup_control_error_requires_readback(
        &ControlClientError::QueueFull
    ));
    assert!(!super::cleanup_control_error_requires_readback(
        &ControlClientError::Service(ControlError::new(ControlErrorCode::InvalidInput))
    ));
}

#[test]
fn scripted_cleanup_channel_observes_unknown_apply_before_identical_retry()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::mpsc;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Request {
        Apply,
        Observe,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Reply {
        ApplyDropped,
        ObserveQueueFull,
        ObserveAbsent,
    }

    let (script_sender, script_receiver) = mpsc::sync_channel(8);
    let mut phase = super::PendingCleanupPhase::Apply;
    assert_eq!(phase, super::PendingCleanupPhase::Apply);
    let mut conflict_phase = super::PendingCleanupPhase::Apply;
    let conflict: Result<(), ControlClientError> = Err(ControlClientError::Service(
        ControlError::new(ControlErrorCode::ApprovalConflict),
    ));
    assert!(!super::cleanup_apply_phase_transition(
        &mut conflict_phase,
        &conflict
    ));
    assert_eq!(conflict_phase, super::PendingCleanupPhase::Observe);
    let mut queue_phase = super::PendingCleanupPhase::Apply;
    let queue_full: Result<(), ControlClientError> = Err(ControlClientError::QueueFull);
    assert!(!super::cleanup_apply_phase_transition(
        &mut queue_phase,
        &queue_full
    ));
    assert_eq!(queue_phase, super::PendingCleanupPhase::Observe);

    script_sender.send((Request::Apply, Reply::ApplyDropped))?;
    let (request, reply) = script_receiver.recv()?;
    assert_eq!(request, Request::Apply);
    assert_eq!(reply, Reply::ApplyDropped);
    let apply_result: Result<(), ControlClientError> = Err(ControlClientError::ResponseDropped);
    assert!(super::cleanup_apply_phase_transition(
        &mut phase,
        &apply_result
    ));

    script_sender.send((Request::Observe, Reply::ObserveQueueFull))?;
    let (request, reply) = script_receiver.recv()?;
    assert_eq!(request, Request::Observe);
    assert_eq!(reply, Reply::ObserveQueueFull);
    let observe_result: Result<super::ApprovalCleanupReadback, ControlClientError> =
        Err(ControlClientError::QueueFull);
    assert!(matches!(
        super::cleanup_observe_phase_transition(&mut phase, observe_result),
        Err(ForgeApprovalCoordinatorError::Control(
            ControlClientError::QueueFull
        ))
    ));
    assert_eq!(phase, super::PendingCleanupPhase::Observe);

    script_sender.send((Request::Observe, Reply::ObserveAbsent))?;
    let (request, reply) = script_receiver.recv()?;
    assert_eq!(request, Request::Observe);
    assert_eq!(reply, Reply::ObserveAbsent);
    assert!(matches!(
        super::cleanup_observe_phase_transition(
            &mut phase,
            Ok(super::ApprovalCleanupReadback::Absent)
        ),
        Ok(super::CleanupReadbackDisposition::Absent)
    ));

    script_sender.send((Request::Apply, Reply::ApplyDropped))?;
    let (request, _reply) = script_receiver.recv()?;
    assert_eq!(request, Request::Apply);
    assert_eq!(phase, super::PendingCleanupPhase::Apply);
    Ok(())
}

#[test]
fn expiry_stop_settlement_observes_only_and_releases_before_or_after()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::mpsc::{self, TryRecvError};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Request {
        Observe,
    }

    let (sender, receiver) = mpsc::sync_channel(4);
    let mut phase = super::PendingCleanupPhase::Observe;

    sender.send(Request::Observe)?;
    assert_eq!(receiver.recv()?, Request::Observe);
    let unknown: Result<super::ApprovalCleanupReadback, ControlClientError> =
        Err(ControlClientError::ResponseDropped);
    assert!(super::cleanup_observe_phase_transition(&mut phase, unknown).is_err());
    assert_eq!(phase, super::PendingCleanupPhase::Observe);

    sender.send(Request::Observe)?;
    assert_eq!(receiver.recv()?, Request::Observe);
    assert!(matches!(
        super::cleanup_observe_phase_transition(
            &mut phase,
            Ok(super::ApprovalCleanupReadback::Absent)
        ),
        Ok(super::CleanupReadbackDisposition::Absent)
    ));
    assert_eq!(phase, super::PendingCleanupPhase::Apply);

    sender.send(Request::Observe)?;
    assert_eq!(receiver.recv()?, Request::Observe);
    assert!(matches!(
        super::cleanup_observe_phase_transition(
            &mut phase,
            Ok(super::ApprovalCleanupReadback::SettledTargetState)
        ),
        Ok(super::CleanupReadbackDisposition::Settled)
    ));
    assert_eq!(phase, super::PendingCleanupPhase::Settled);
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
    Ok(())
}

#[test]
fn approval_reply_loss_is_distinct_from_closed_before_enqueue()
-> Result<(), Box<dyn std::error::Error>> {
    let (sender, requests) = mpsc::sync_channel(1);
    let client = super::ForgeApprovalCoordinatorClient {
        sender,
        accepting: Arc::new(AtomicBool::new(true)),
    };
    let dropper = std::thread::spawn(move || {
        let _req = requests.recv();
    });
    let lost = client
        .list_pending(scope()?)
        .err()
        .ok_or("dropped reply succeeded")?;
    dropper.join().map_err(|_| "dropper panicked")?;
    assert!(matches!(
        lost,
        ForgeApprovalCoordinatorError::ResponseDropped
    ));
    assert_eq!(
        lost.view().outcome(),
        crate::ControlOperationOutcome::Unknown
    );
    let (sender, receiver) = mpsc::sync_channel(1);
    drop(receiver);
    let client = super::ForgeApprovalCoordinatorClient {
        sender,
        accepting: Arc::new(AtomicBool::new(true)),
    };
    let closed = client
        .list_pending(scope()?)
        .err()
        .ok_or("closed queue succeeded")?;
    assert!(matches!(closed, ForgeApprovalCoordinatorError::Closed));
    assert_eq!(
        closed.view().outcome(),
        crate::ControlOperationOutcome::NotAdmitted
    );
    Ok(())
}

#[test]
fn shutdown_error_still_joins_the_owned_worker() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    use std::time::Duration;

    let (sender, requests) = mpsc::sync_channel(1);
    let (reply_sent_tx, reply_sent_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let thread = std::thread::spawn(move || {
        if let Ok(super::ApprovalCoordinatorRequest::Shutdown { response }) = requests.recv() {
            let _ = response.send(Err(ForgeApprovalCoordinatorError::Closed));
            let _ = reply_sent_tx.send(());
            let _ = release_rx.recv();
        }
    });
    let coordinator = super::ForgeApprovalCoordinator {
        client: super::ForgeApprovalCoordinatorClient {
            sender,
            accepting: Arc::new(AtomicBool::new(true)),
        },
        thread: Some(thread),
    };
    let accepting = Arc::clone(&coordinator.client.accepting);
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let caller = std::thread::spawn(move || {
        let mut coordinator = coordinator;
        let _ = done_tx.send(coordinator.shutdown());
    });
    reply_sent_rx.recv_timeout(Duration::from_secs(2))?;
    let premature = done_rx.recv_timeout(Duration::from_millis(50));
    release_tx.send(())?;
    caller.join().map_err(|_| "shutdown caller panicked")?;
    assert!(
        matches!(premature, Err(mpsc::RecvTimeoutError::Timeout)),
        "shutdown returned its error before joining the worker"
    );
    assert!(matches!(
        done_rx.recv_timeout(Duration::from_secs(2))?,
        Err(ForgeApprovalCoordinatorError::Closed)
    ));
    assert!(!accepting.load(Ordering::Acquire));
    Ok(())
}

fn scope() -> Result<ResolvedWorkspaceScope, Box<dyn std::error::Error>> {
    Ok(ResolvedWorkspaceScope::from_observation(
        WorkspaceId::from_uuid(id(1)),
        WorkspaceRevision::INITIAL,
        WorkspaceLocator::new(
            LocationId::from_uuid(id(2)),
            LocationRevision::INITIAL,
            Path::new("workspace"),
        )?,
    ))
}

fn request(
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    execution_id: forge_domain::ExecutionId,
) -> Result<ExecutionRequest, Box<dyn std::error::Error>> {
    Ok(ExecutionRequest::new(
        ExecutionAttribution::new(execution_id, scope.workspace_id(), activity_id),
        forge_domain::ExecutionKind::Structured {
            program: ExecutionProgram::new("/usr/bin/true".into())?,
            arguments: Vec::new(),
        },
        None,
        ExecutionLimits::new(
            ExecutionTimeoutMillis::new(1_000)?,
            ExecutionOutputLimit::DEFAULT,
        ),
        ExecutionPermissions::new(true, false, false),
    )?)
}

fn authority(
    scope: ResolvedWorkspaceScope,
    activity_id: ActivityId,
    session_id: AgentSessionId,
) -> Result<AgentExecutionAuthorityRequest, Box<dyn std::error::Error>> {
    Ok(AgentExecutionAuthorityRequest {
        session_id,
        scope,
        activity_id,
        agent_id: AgentInstanceId::from_uuid(id(4)),
        expected_revision: AgentInstanceRevision::INITIAL,
        principal: forge_domain::AuthenticatedPrincipal::TrustedStdio,
        attribution: GoalNodeAttribution::new(
            GoalId::from_uuid(id(5)),
            GoalRevision::INITIAL,
            forge_domain::DagRevisionNumber::INITIAL,
            forge_domain::DagNodeId::from_uuid(id(6)),
            forge_domain::DagNodeRevision::INITIAL,
        ),
        command_id: ExecutionCommandId::new("make:package".to_owned())?,
    })
}

fn package_evidence(fingerprint: u8) -> ProjectCommandEvidence {
    ProjectCommandEvidence::new(
        ProjectCommandClass::GeneratedPackage,
        ProjectCommandCatalogFingerprint::from_hash(FileContentHash::from_bytes(
            [fingerprint; FileContentHash::BYTE_LEN],
        )),
    )
}

fn authorization(submit: &SubmitExecutionForApproval) -> ExecutionAuthorizationRequest {
    ExecutionAuthorizationRequest::new(
        submit.request.id(),
        submit.scope.workspace_id(),
        submit.activity_id,
        execution_request_digest(&submit.request),
        submit.action(),
        RequestedExecutionPermissions::new(submit.request.permissions()),
    )
}

fn binding(submit: &SubmitExecutionForApproval) -> ApprovalAgentBindingDigest {
    ApprovalAgentBindingDigest::from_provenance(&submit.origin.provenance(submit.request.id()))
}

#[test]
fn scripted_shutdown_error_combiner_preserves_each_independent_phase() {
    let cleanup = ForgeApprovalCoordinatorError::CleanupIncomplete;
    let execution = ForgeExecutionCoordinatorError::JournalTimeout;
    let combined = super::combine_shutdown_phases(Err(cleanup), Err(execution));
    match combined {
        Err(ForgeApprovalCoordinatorError::ApprovalCleanupAndExecution { cleanup, execution }) => {
            assert!(matches!(
                *cleanup,
                ForgeApprovalCoordinatorError::CleanupIncomplete
            ));
            assert!(matches!(
                *execution,
                ForgeExecutionCoordinatorError::JournalTimeout
            ));
        }
        other => assert!(other.is_err()),
    }

    let cleanup_only = super::combine_shutdown_phases(
        Err(ForgeApprovalCoordinatorError::CleanupIncomplete),
        Ok(3),
    );
    assert!(matches!(
        cleanup_only,
        Err(ForgeApprovalCoordinatorError::CleanupIncomplete)
    ));

    let execution_only =
        super::combine_shutdown_phases(Ok(2), Err(ForgeExecutionCoordinatorError::JournalTimeout));
    assert!(matches!(
        execution_only,
        Err(ForgeApprovalCoordinatorError::Execution(
            ForgeExecutionCoordinatorError::JournalTimeout
        ))
    ));
}

#[test]
fn approval_error_projection_preserves_causal_failure_family() {
    assert_eq!(
        ForgeApprovalCoordinatorError::CleanupIncomplete
            .view()
            .code(),
        ControlErrorCode::ApprovalConflict
    );
    assert_eq!(
        ForgeApprovalCoordinatorError::AttributionMismatch
            .view()
            .code(),
        ControlErrorCode::ExecutionProvenanceConflict
    );
    assert_eq!(
        ForgeApprovalCoordinatorError::Clock.view().code(),
        ControlErrorCode::Internal
    );
    assert_eq!(
        ForgeApprovalCoordinatorError::InternalInvariant
            .view()
            .code(),
        ControlErrorCode::Internal
    );
    assert_eq!(
        ForgeApprovalCoordinatorError::SpawnThread(std::io::Error::other("test"))
            .view()
            .code(),
        ControlErrorCode::WorkerClosed
    );
}

#[test]
fn pending_and_existing_targets_are_projected_to_the_correct_identity() {
    let approval_id = ApprovalRequestId::from_uuid(id(0xA1));
    let execution_id = ExecutionId::from_uuid(id(0xA2));
    let pending = ForgeApprovalCoordinatorError::PendingApprovalConflict {
        approval_id,
        execution_id,
    }
    .view();
    assert_eq!(
        pending.code(),
        ControlErrorCode::ExecutionProvenanceConflict
    );
    assert_eq!(
        pending.recovery_action(),
        crate::ControlRecoveryAction::InspectApproval
    );
    assert_eq!(
        pending.details(),
        ControlErrorDetails::ApprovalTarget {
            approval_id,
            execution_id,
        }
    );
    let existing = ForgeApprovalCoordinatorError::ExistingExecutionConflict { execution_id }.view();
    assert_eq!(existing.code(), ControlErrorCode::ExecutionConflict);
    assert_eq!(
        existing.details(),
        ControlErrorDetails::ExecutionTarget { execution_id }
    );
}

#[test]
fn generated_package_pending_resubmission_fences_session_and_catalog_fingerprint()
-> Result<(), Box<dyn std::error::Error>> {
    let scope = scope()?;
    let activity_id = ActivityId::from_uuid(id(3));
    let execution_id = forge_domain::ExecutionId::from_uuid(id(7));
    let original = SubmitExecutionForApproval::project_command(
        scope.clone(),
        activity_id,
        forge_domain::RuntimeInstanceId::from_uuid(id(8)),
        request(&scope, activity_id, execution_id)?,
        package_evidence(0x51),
        authority(scope.clone(), activity_id, AgentSessionId::from_uuid(id(9)))?,
    )?
    .with_approval_id(ApprovalRequestId::from_uuid(id(10)));
    assert_eq!(
        original.action(),
        forge_domain::ExecutionActionClass::GeneratedProjectCommand
    );
    let original_authorization = authorization(&original);
    let original_binding = binding(&original);
    let pending = forge_domain::RegisteredApprovalRequest::pending(
        ApprovalRequestId::from_uuid(id(10)),
        original_authorization,
        PolicyRevision::INITIAL,
        TimestampMillis::new(1)?,
        TimestampMillis::new(2)?,
    )?
    .with_agent_binding(original_binding);

    let changed_session = SubmitExecutionForApproval::project_command(
        scope.clone(),
        activity_id,
        forge_domain::RuntimeInstanceId::from_uuid(id(8)),
        request(&scope, activity_id, execution_id)?,
        package_evidence(0x51),
        authority(
            scope.clone(),
            activity_id,
            AgentSessionId::from_uuid(id(11)),
        )?,
    )?;
    assert!(!pending_approval_matches_submission(
        &pending,
        authorization(&changed_session),
        Some(binding(&changed_session)),
    ));

    let changed_fingerprint = SubmitExecutionForApproval::project_command(
        scope.clone(),
        activity_id,
        forge_domain::RuntimeInstanceId::from_uuid(id(8)),
        request(&scope, activity_id, execution_id)?,
        package_evidence(0x52),
        authority(scope, activity_id, AgentSessionId::from_uuid(id(9)))?,
    )?;
    assert!(!pending_approval_matches_submission(
        &pending,
        authorization(&changed_fingerprint),
        Some(binding(&changed_fingerprint)),
    ));
    Ok(())
}

#[test]
fn expired_pending_entries_free_capacity_without_a_listing()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = ExpiryRuntimeFixture::new()?;
    let scope = fixture.scope.clone();
    let owner = crate::approval_cleanup::ApprovalCleanupOwner::new();
    let permit = fixture
        .control
        .take()
        .ok_or("fixture control missing")?
        .mint_approval_cleanup_permit(owner, scope.clone())?;
    let (control_client, requests) = ForgeControlClient::journal_test_channel(1);
    let handler = thread::spawn(move || {
        while let Ok(request) = requests.recv() {
            if let ForgeControlRequest::ApprovalCreate { request, response } = request {
                let record = RegisteredApprovalRequest::pending(
                    request.approval_id,
                    request.request,
                    PolicyRevision::INITIAL,
                    request.activity.observed_at,
                    request.expires_at,
                )
                .map_err(|_| ControlError::new(ControlErrorCode::Internal));
                let _ignored = response.send(record);
            }
        }
    });
    let (dummy_control, _dummy_requests) = ForgeControlClient::journal_test_channel(1);
    let mut execution = ForgeExecutionCoordinator::start(dummy_control, 1)?;
    let (_runtime_sender, runtime_receiver) = mpsc::sync_channel(1);
    let mut runtime = super::ApprovalRuntime::new(
        control_client,
        execution.client(),
        runtime_receiver,
        Arc::new(AtomicBool::new(true)),
    );
    runtime
        .known_scopes
        .insert(scope.workspace_id(), scope.clone());
    runtime.cleanup_permits.insert(scope.workspace_id(), permit);

    let activity_id = ActivityId::from_uuid(id(3));
    let submit = SubmitExecutionForApproval::project_command(
        scope.clone(),
        activity_id,
        forge_domain::RuntimeInstanceId::from_uuid(id(8)),
        request(&scope, activity_id, ExecutionId::from_uuid(id(7)))?,
        package_evidence(0x51),
        authority(scope, activity_id, AgentSessionId::from_uuid(id(9)))?,
    )?;
    for (expires_at, admitted) in [(i64::MAX, false), (1, true)] {
        runtime.pending = (0..super::MAX_PENDING_APPROVALS)
            .map(|index| {
                Ok((
                    ApprovalRequestId::from_uuid(id(0x1000 + u128::try_from(index)?)),
                    TimestampMillis::new(expires_at)?,
                ))
            })
            .collect::<Result<_, Box<dyn std::error::Error>>>()?;
        match runtime.submit_execution(&submit) {
            Ok(submission) if admitted => {
                assert_eq!(runtime.pending.len(), 1);
                assert!(runtime.pending.contains_key(&submission.approval_id()));
            }
            Err(ForgeApprovalCoordinatorError::PendingCapacity) if !admitted => {}
            other => return Err(format!("expiry {expires_at}: unexpected {other:?}").into()),
        }
    }
    drop(runtime);
    handler.join().map_err(|_| "approval handler panicked")?;
    let _ = execution.shutdown()?;
    fixture.finish()
}
