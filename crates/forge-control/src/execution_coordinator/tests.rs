use crate::execution_journal::JournalReadback;
use crate::{ControlClientError, JournalFailure, JournalFailureStage};
mod persistence_output_readback;
mod pre_spawn_rejection;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use forge_domain::{
    ActivityCoordinatorActor, ActivityId, AgentDagDraft, AgentDagPlanRequest,
    AgentDagPlanRequestId, AgentDeclaredRole, AgentDisplayName, AgentFocus, AgentFocusNode,
    AgentInstanceId, AgentInstanceRevision, AgentTransportKind, AgentWorkUpdateId,
    AgentWorkUpdateSequence, AuthenticatedPrincipal, BeginExecution, DagAcceptanceCriterion,
    DagNodeDefinition, DagNodeId, DagNodeObjective, DagNodeOrdinal, DagNodeRevision, DagNodeTitle,
    DagRevision, DagRevisionId, DagRevisionNumber, EstablishWorkspace, ExecutionActionClass,
    ExecutionArgument, ExecutionAttribution, ExecutionAuthorizationRequest, ExecutionCommandId,
    ExecutionFailureCode, ExecutionGrantId, ExecutionGrantRevision, ExecutionId, ExecutionKind,
    ExecutionLimits, ExecutionOutputChunk, ExecutionOutputCursor, ExecutionOutputEvent,
    ExecutionOutputLimit, ExecutionOutputRead, ExecutionOutputSequence, ExecutionOutputStream,
    ExecutionPermissions, ExecutionProgram, ExecutionRequest, ExecutionRequestDigest,
    ExecutionRevision, ExecutionState, ExecutionTimeoutMillis, GoalAttribution, GoalContract,
    GoalId, GoalNodeAttribution, GoalObjective, GoalRevision, GoalStatement, LocationId,
    LocationRevision, MarkExecutionRunning, RegisteredAgentInstance, RegisteredDagNode,
    RegisteredGoal, RequestedExecutionPermissions, RuntimeInstanceId, TimestampMillis, WorkspaceId,
    WorkspaceRevision, WorkspaceRoot,
};
use forge_execution::{ExecutionSupervisorError, SupervisorStartIdentity};
use forge_persistence::{GlobalRegistry, WorkspaceStore};
use forge_workspace::WorkspaceLocator;
use forge_workspace::{LocationService, WorkspaceStateLayout};
use uuid::Uuid;

use super::{
    AckReadback, ActiveExecution, AgentExecutionAuthorityRequest, AutoCoordinatorAuthorization,
    COORDINATOR_QUEUE_CAPACITY, CoordinatorAuthorization, CoordinatorReceive, CoordinatorRequest,
    CoordinatorRuntime, EXECUTION_WAIT_CANCELLATION_CAPACITY, EXECUTION_WAIT_CANCELLED,
    EXECUTION_WAIT_COMPLETED, ExecutionCoordinatorStartRequest, ExecutionJournalAuthority,
    ExecutionLaunchKind, ExecutionStartIdentity, ExecutionWaitCompletionBridge,
    ExecutionWaitHandle, ExecutionWaitObservation, ExecutionWaitRequest, ExecutionWaitResult,
    ExecutionWaiterId, ForgeExecutionCoordinatorClient, ForgeExecutionCoordinatorError,
    ForgeExecutionCoordinatorShutdown, JournalProgress, JournalWorkState,
    MAX_EXECUTION_WAIT_TIMEOUT, MAX_EXECUTION_WAITERS, MAX_TERMINAL_BACKLOG, PendingExecutionWait,
    PendingStart, PendingStartAckPhase, PendingStartOutcome, PendingTerminal,
    ResolvedWorkspaceScope, StartAuthorizationReplayIdentity, TerminalAckPhase, TerminalStep,
    classify_ack_readback, derive_launch_kind_parts,
};
use crate::worker::ForgeControlRequest;
use crate::{
    AgentDagPlanCommitRequest, AgentFocusRequest, CoordinatorClaimRequest, DagNodeStartRequest,
    ForgeControl, ForgeControlClient, ForgeControlWorker, command::RUST_CI_PROGRAM,
};

#[test]
fn shutdown_error_still_joins_the_owned_worker() -> Result<(), Box<dyn Error>> {
    let (sender, requests) = mpsc::sync_channel(1);
    let (reply_sent_tx, reply_sent_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let thread = thread::spawn(
        move || -> Result<ForgeExecutionCoordinatorShutdown, ForgeExecutionCoordinatorError> {
            if !matches!(requests.recv(), Ok(CoordinatorRequest::Shutdown)) {
                return Err(ForgeExecutionCoordinatorError::Closed);
            }
            let _ = reply_sent_tx.send(());
            let _ = release_rx.recv();
            Err(ForgeExecutionCoordinatorError::Closed)
        },
    );
    let (cancellation_sender, _cancellation_receiver) = mpsc::sync_channel(1);
    let coordinator = super::ForgeExecutionCoordinator {
        client: super::ForgeExecutionCoordinatorClient {
            sender,
            cancellation_sender,
            accepting: Arc::new(AtomicBool::new(true)),
            verification_cancellation: Arc::new(AtomicBool::new(false)),
            next_waiter_id: Arc::new(AtomicU64::new(1)),
            rust_ci_available: false,
        },
        thread: Some(thread),
    };
    let accepting = Arc::clone(&coordinator.client.accepting);
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let caller = thread::spawn(move || {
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
        Err(ForgeExecutionCoordinatorError::Closed)
    ));
    assert!(!accepting.load(Ordering::Acquire));
    Ok(())
}

#[test]
fn shutdown_owner_panic_returns_thread_panicked() {
    let (sender, _receiver) = mpsc::sync_channel(1);
    let thread = thread::spawn(
        || -> Result<ForgeExecutionCoordinatorShutdown, ForgeExecutionCoordinatorError> {
            std::panic::resume_unwind(Box::new("owned coordinator worker panic"));
        },
    );
    let mut coordinator = super::ForgeExecutionCoordinator {
        client: super::ForgeExecutionCoordinatorClient {
            sender,
            cancellation_sender: mpsc::sync_channel(1).0,
            accepting: Arc::new(AtomicBool::new(true)),
            verification_cancellation: Arc::new(AtomicBool::new(false)),
            next_waiter_id: Arc::new(AtomicU64::new(1)),
            rust_ci_available: false,
        },
        thread: Some(thread),
    };
    assert!(matches!(
        coordinator.shutdown(),
        Err(ForgeExecutionCoordinatorError::ThreadPanicked)
    ));
}

#[test]
fn shutdown_marker_send_failure_returns_actual_join_result() -> Result<(), Box<dyn Error>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    drop(receiver);
    let thread = thread::spawn(|| {
        Ok::<_, ForgeExecutionCoordinatorError>(ForgeExecutionCoordinatorShutdown {
            cancelled: 0,
            terminal_records: 0,
        })
    });
    let mut coordinator = super::ForgeExecutionCoordinator {
        client: super::ForgeExecutionCoordinatorClient {
            sender,
            cancellation_sender: mpsc::sync_channel(1).0,
            accepting: Arc::new(AtomicBool::new(true)),
            verification_cancellation: Arc::new(AtomicBool::new(false)),
            next_waiter_id: Arc::new(AtomicU64::new(1)),
            rust_ci_available: false,
        },
        thread: Some(thread),
    };
    let report = coordinator.shutdown()?;
    assert_eq!(report.cancelled(), 0);
    assert_eq!(report.terminal_records(), 0);
    Ok(())
}

#[test]
fn disconnected_runtime_empty_teardown_returns_success() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (sender, receiver) = mpsc::sync_channel(1);
    drop(sender);
    let (_cancellation_sender, cancellation_receiver) =
        mpsc::sync_channel(EXECUTION_WAIT_CANCELLATION_CAPACITY);
    let accepting = Arc::new(AtomicBool::new(true));
    let verification_cancellation = Arc::new(AtomicBool::new(false));
    let runtime = CoordinatorRuntime::new(
        fixture.workspace.client.clone(),
        forge_execution::ExecutionSupervisor::start(1)?,
        receiver,
        cancellation_receiver,
        Arc::clone(&accepting),
        verification_cancellation,
        super::RustCiRuntimeMode::Disabled,
    );
    let owner = thread::spawn(move || runtime.run());
    let report = owner
        .join()
        .map_err(|_| "disconnected coordinator worker panicked")??;
    assert_eq!(report.cancelled(), 0);
    assert_eq!(report.terminal_records(), 0);
    assert!(!accepting.load(Ordering::Acquire));
    fixture.finish()?;
    Ok(())
}

#[test]
fn disconnected_runtime_with_journal_owner_loss_retains_running() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new_output()?;
    let (runtime, journal_owner, committed_rx, _release_tx, keepalive) =
        scripted_dropped_output_runtime(&fixture, 1, false, false)?;
    let owner = thread::spawn(move || runtime.run());
    committed_rx
        .recv_timeout(Duration::from_secs(3))?
        .map_err(|error| format!("durable output journal failed: {error:?}"))?;
    journal_owner
        .join()
        .map_err(|_| "journal owner thread panicked")?;
    drop(keepalive);
    let result = owner
        .join()
        .map_err(|_| "disconnected coordinator worker panicked")?;
    assert!(matches!(
        result,
        Err(ForgeExecutionCoordinatorError::JournalFailure(
            JournalFailure {
                stage: JournalFailureStage::OutputReadback,
                code: Some(crate::ControlErrorCode::WorkerClosed),
                ..
            }
        ))
    ));
    assert_eq!(
        fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("running execution disappeared after owner loss")?
            .state(),
        ExecutionState::Running
    );
    fixture.finish()?;
    Ok(())
}

#[test]
fn disconnected_runtime_unknown_pending_start_times_out_and_joins() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, client) = runtime_and_client(&fixture)?;
    let (_identity, _layout, _request) =
        install_pending_start_fixture(&mut runtime, &fixture, ExecutionLaunchKind::Baseline)?;
    drop(client);
    let owner = thread::spawn(move || runtime.run());
    let result = owner
        .join()
        .map_err(|_| "disconnected coordinator worker panicked")?;
    assert!(matches!(
        result,
        Err(ForgeExecutionCoordinatorError::JournalTimeout)
    ));
    assert_eq!(
        fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("running execution disappeared after unknown Start timeout")?
            .state(),
        ExecutionState::Running
    );
    fixture.finish()?;
    Ok(())
}

#[test]
fn coordinator_submit_distinguishes_admitted_reply_loss_from_closed_queue()
-> Result<(), Box<dyn Error>> {
    let (sender, requests) = mpsc::sync_channel(1);
    let owner = thread::spawn(move || {
        let request = requests.recv().map_err(|error| error.to_string())?;
        let CoordinatorRequest::Cancel { response, .. } = request else {
            return Err("expected cancel request".to_owned());
        };
        drop(response);
        Ok::<(), String>(())
    });
    let (cancellation_sender, _cancellation_receiver) = mpsc::sync_channel(1);
    let client = super::ForgeExecutionCoordinatorClient {
        sender,
        cancellation_sender,
        accepting: Arc::new(AtomicBool::new(true)),
        verification_cancellation: Arc::new(AtomicBool::new(false)),
        next_waiter_id: Arc::new(AtomicU64::new(1)),
        rust_ci_available: false,
    };
    let error = client
        .cancel_execution(ExecutionId::from_uuid(id(0xC001)))
        .err()
        .ok_or("dropped admitted reply must remain unknown")?;
    assert!(matches!(
        error,
        ForgeExecutionCoordinatorError::ResponseDropped
    ));
    owner.join().map_err(|_| "reply owner panicked")??;

    let (closed_sender, closed_receiver) = mpsc::sync_channel(1);
    drop(closed_receiver);
    let closed_client = super::ForgeExecutionCoordinatorClient {
        sender: closed_sender,
        cancellation_sender: mpsc::sync_channel(1).0,
        accepting: Arc::new(AtomicBool::new(true)),
        verification_cancellation: Arc::new(AtomicBool::new(false)),
        next_waiter_id: Arc::new(AtomicU64::new(1)),
        rust_ci_available: false,
    };
    assert!(matches!(
        closed_client.cancel_execution(ExecutionId::from_uuid(id(0xC002))),
        Err(ForgeExecutionCoordinatorError::Closed)
    ));
    Ok(())
}

static NEXT_WAIT_FIXTURE: AtomicU64 = AtomicU64::new(1);
static NEXT_WAIT_REQUEST: AtomicU64 = AtomicU64::new(1);

fn id(value: u128) -> Uuid {
    Uuid::from_u128(value)
}

fn start_request(
    action: forge_domain::ExecutionActionClass,
    command_id: &str,
    program: &str,
    argument: &str,
    permissions: ExecutionPermissions,
) -> Result<ExecutionCoordinatorStartRequest, Box<dyn Error>> {
    let workspace_id = WorkspaceId::from_uuid(id(1));
    let activity_id = ActivityId::from_uuid(id(2));
    let execution_id = ExecutionId::from_uuid(id(3));
    let scope = ResolvedWorkspaceScope::from_observation(
        workspace_id,
        WorkspaceRevision::INITIAL,
        WorkspaceLocator::new(
            LocationId::from_uuid(id(4)),
            LocationRevision::INITIAL,
            Path::new("workspace"),
        )?,
    );
    let request = ExecutionRequest::new(
        ExecutionAttribution::new(execution_id, workspace_id, activity_id),
        ExecutionKind::Structured {
            program: ExecutionProgram::new(PathBuf::from(program))?,
            arguments: vec![ExecutionArgument::new(OsString::from(argument))?],
        },
        None,
        ExecutionLimits::new(
            ExecutionTimeoutMillis::new(1_000)?,
            ExecutionOutputLimit::DEFAULT,
        ),
        permissions,
    )?;
    let origin = if action == forge_domain::ExecutionActionClass::DiscoveredProjectCommand {
        super::ExecutionStartOrigin::AgentProjectCommand {
            goal: None,
            authority: Box::new(forge_control_authority(&scope, activity_id, command_id)?),
            project_command: forge_domain::ProjectCommandEvidence::new(
                forge_domain::ProjectCommandClass::Verify,
                forge_domain::ProjectCommandCatalogFingerprint::from_hash(
                    forge_domain::FileContentHash::from_bytes(
                        [0xA5; forge_domain::FileContentHash::BYTE_LEN],
                    ),
                ),
            ),
            verification_input: None,
            admission_envelope: None,
        }
    } else {
        super::ExecutionStartOrigin::Direct { goal: None }
    };
    let authorization = ExecutionAuthorizationRequest::new(
        execution_id,
        workspace_id,
        activity_id,
        ExecutionRequestDigest::from_bytes([0; 32]),
        action,
        RequestedExecutionPermissions::new(permissions),
    );
    Ok(ExecutionCoordinatorStartRequest {
        scope,
        activity_id,
        runtime_instance_id: RuntimeInstanceId::from_uuid(id(5)),
        authorization: CoordinatorAuthorization::Explicit {
            grant_id: ExecutionGrantId::from_uuid(id(6)),
            grant_revision: ExecutionGrantRevision::INITIAL,
        },
        authorization_request: authorization,
        request,
        origin,
    })
}

#[test]
fn active_replay_identity_fences_explicit_grants_and_keeps_auto_selectors_opaque()
-> Result<(), Box<dyn Error>> {
    let request = || {
        start_request(
            ExecutionActionClass::DirectStructured,
            "",
            "/usr/bin/true",
            "",
            ExecutionPermissions::new(false, false, false),
        )
    };

    let original = request()?;
    let original_identity = ExecutionStartIdentity::from_request(&original);
    let exact_retry = request()?;
    assert_eq!(
        original_identity,
        ExecutionStartIdentity::from_request(&exact_retry),
        "an exact explicit grant retry must retain active replay"
    );

    let mut changed_grant = request()?;
    changed_grant.authorization = CoordinatorAuthorization::Explicit {
        grant_id: ExecutionGrantId::from_uuid(id(0xD101)),
        grant_revision: ExecutionGrantRevision::INITIAL,
    };
    assert_ne!(
        original_identity,
        ExecutionStartIdentity::from_request(&changed_grant),
        "a different explicit grant must not replay an active execution"
    );

    let mut changed_revision = request()?;
    changed_revision.authorization = CoordinatorAuthorization::Explicit {
        grant_id: ExecutionGrantId::from_uuid(id(6)),
        grant_revision: ExecutionGrantRevision::new(2)?,
    };
    assert_ne!(
        original_identity,
        ExecutionStartIdentity::from_request(&changed_revision),
        "a different pre-consumption revision must not replay an active execution"
    );

    let mut first_auto = request()?;
    first_auto.authorization = CoordinatorAuthorization::Auto(AutoCoordinatorAuthorization::new(
        forge_domain::AutoApprovalScopeId::from_uuid(id(0xD201)),
        forge_domain::AutoApprovalScopeRevision::INITIAL,
        forge_domain::ApprovalRequestId::from_uuid(id(0xD202)),
        ExecutionGrantId::from_uuid(id(0xD203)),
    ));
    let first_auto_identity = ExecutionStartIdentity::from_request(&first_auto);
    assert_ne!(
        original_identity, first_auto_identity,
        "an explicit request must not replay through Auto authorization"
    );

    let mut refreshed_auto = request()?;
    refreshed_auto.authorization =
        CoordinatorAuthorization::Auto(AutoCoordinatorAuthorization::new(
            forge_domain::AutoApprovalScopeId::from_uuid(id(0xD211)),
            forge_domain::AutoApprovalScopeRevision::new(2)?,
            forge_domain::ApprovalRequestId::from_uuid(id(0xD212)),
            ExecutionGrantId::from_uuid(id(0xD213)),
        ));
    assert_eq!(
        first_auto_identity,
        ExecutionStartIdentity::from_request(&refreshed_auto),
        "a fresh Auto selector set must replay the same active execution"
    );
    Ok(())
}

fn forge_control_authority(
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    command_id: &str,
) -> Result<super::AgentExecutionAuthorityRequest, Box<dyn Error>> {
    Ok(super::AgentExecutionAuthorityRequest {
        session_id: forge_domain::AgentSessionId::from_uuid(id(7)),
        scope: scope.clone(),
        activity_id,
        agent_id: AgentInstanceId::from_uuid(id(7)),
        expected_revision: AgentInstanceRevision::INITIAL,
        principal: AuthenticatedPrincipal::TrustedStdio,
        attribution: GoalNodeAttribution::new(
            GoalId::from_uuid(id(8)),
            GoalRevision::INITIAL,
            DagRevisionNumber::INITIAL,
            DagNodeId::from_uuid(id(9)),
            DagNodeRevision::INITIAL,
        ),
        command_id: ExecutionCommandId::new(command_id.to_owned())?,
    })
}

fn timestamp(value: i64) -> Result<TimestampMillis, Box<dyn Error>> {
    Ok(TimestampMillis::new(value)?)
}

struct WaitWorkspace {
    root: PathBuf,
    workspace_root: PathBuf,
    scope: ResolvedWorkspaceScope,
    client: ForgeControlClient,
    worker: ForgeControlWorker,
}

impl WaitWorkspace {
    fn new(serial: u64) -> Result<Self, Box<dyn Error>> {
        let root = std::env::temp_dir().join(format!(
            "heterarchy-forge-execution-wait-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir_all(&root)?;
        let location_root = root.join("location");
        fs::create_dir_all(&location_root)?;
        let registry_path = root.join("registry.sqlite3");
        let location_id = LocationId::from_uuid(id(0xF000 + u128::from(serial)));
        let mut locations = LocationService::new(GlobalRegistry::open(&registry_path)?);
        let _location = locations.register_selected_path(
            location_id,
            "Wait fixture",
            &location_root,
            timestamp(1)?,
        )?;
        let workspace_root = location_root.join("workspace");
        fs::create_dir_all(&workspace_root)?;
        let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
        let durable_root = WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?;
        let workspace_id = WorkspaceId::from_uuid(id(0xF100 + u128::from(serial)));
        let establish = EstablishWorkspace::new(
            workspace_id,
            location_id,
            durable_root,
            layout.root_fingerprint()?,
            timestamp(2)?,
        );
        let store = WorkspaceStore::open(&layout, &establish)?;
        drop(store);
        drop(locations);
        let (client, worker) = ForgeControlWorker::start(ForgeControl::for_test(
            GlobalRegistry::open(&registry_path)?,
        ))?;
        let locator = client
            .workspace_discover(location_id, LocationRevision::INITIAL)?
            .into_iter()
            .find(|entry| entry.display_name() == "workspace")
            .ok_or("wait fixture Workspace was not discovered")?
            .locator()
            .clone();
        let scope = client.resolve_workspace(location_id, LocationRevision::INITIAL, locator)?;
        Ok(Self {
            root,
            workspace_root,
            scope,
            client,
            worker,
        })
    }
}

struct WaitFixture {
    workspace: WaitWorkspace,
    authority: AgentExecutionAuthorityRequest,
    execution_id: ExecutionId,
    running_revision: ExecutionRevision,
}

impl WaitFixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        Self::new_with_command("/usr/bin/true", &[])
    }

    fn new_output() -> Result<Self, Box<dyn Error>> {
        Self::new_with_command("/usr/bin/printf", &["durable-output"])
    }

    fn new_with_command(program: &str, arguments: &[&str]) -> Result<Self, Box<dyn Error>> {
        let serial = NEXT_WAIT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let workspace = WaitWorkspace::new(serial)?;
        let activity_id = ActivityId::from_uuid(id(0xF200 + u128::from(serial)));
        let owner = RuntimeInstanceId::from_uuid(id(0xF300 + u128::from(serial)));
        let client = &workspace.client;
        let _activity = client
            .bootstrap_activity(
                workspace.scope.clone(),
                activity_id,
                owner,
                timestamp(10)?,
                timestamp(60_000)?,
            )?
            .activity()
            .cloned()
            .ok_or("wait fixture Activity was not created")?;
        let (agent_id, attached, actor) =
            attach_wait_agent(client, &workspace.scope, activity_id, serial)?;
        let attribution = create_wait_goal_and_focus(
            client,
            &workspace.scope,
            activity_id,
            agent_id,
            attached.revision(),
            actor,
            serial,
        )?;
        let focused = client.agent_list(crate::AgentListRequest {
            scope: workspace.scope.clone(),
            activity_id: Some(activity_id),
            now: timestamp(16)?,
            limit: forge_domain::AgentListLimit::DEFAULT,
        })?;
        let focused_agent = focused
            .into_iter()
            .find(|projection| projection.agent().id() == agent_id)
            .ok_or("wait fixture focused Agent was not found")?;
        let authority = AgentExecutionAuthorityRequest {
            session_id: attached
                .session_id()
                .ok_or("wait fixture Agent session is unresolved")?,
            scope: workspace.scope.clone(),
            activity_id,
            agent_id,
            expected_revision: focused_agent.agent().revision(),
            principal: AuthenticatedPrincipal::TrustedStdio,
            attribution,
            command_id: ExecutionCommandId::new("make:ci".to_owned())?,
        };
        let (execution_id, running_revision) = seed_wait_execution(
            &workspace,
            activity_id,
            owner,
            &authority,
            serial,
            program,
            arguments,
        )?;
        Ok(Self {
            workspace,
            authority,
            execution_id,
            running_revision,
        })
    }

    fn finish(mut self) -> Result<(), Box<dyn Error>> {
        self.workspace.worker.shutdown()?;
        fs::remove_dir_all(self.workspace.root)?;
        Ok(())
    }
}

fn attach_wait_agent(
    client: &ForgeControlClient,
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    serial: u64,
) -> Result<
    (
        AgentInstanceId,
        RegisteredAgentInstance,
        ActivityCoordinatorActor,
    ),
    Box<dyn Error>,
> {
    let agent_id = AgentInstanceId::from_uuid(id(0xF400 + u128::from(serial)));
    let session_id = forge_domain::AgentSessionId::from_uuid(agent_id.into_uuid());
    let _session = client.agent_session_open(forge_domain::OpenAgentSession::new(
        session_id,
        forge_domain::AgentSessionOpenRequestId::from_uuid(id(agent_id
            .into_uuid()
            .as_u128()
            .wrapping_add(0x100))),
        AuthenticatedPrincipal::TrustedStdio,
        timestamp(11)?,
    ))?;
    let agent = RegisteredAgentInstance::create_bound(
        agent_id,
        scope.workspace_id(),
        activity_id,
        session_id,
        AgentDisplayName::new("Wait worker".to_owned())?,
        AgentDeclaredRole::new("worker".to_owned())?,
        AgentTransportKind::Stdio,
        AuthenticatedPrincipal::TrustedStdio,
        timestamp(11)?,
    );
    let attached = crate::legacy_agent_fixture::seed_client_agent(
        client,
        scope,
        &agent,
        forge_domain::AgentEventId::from_uuid(agent_id.into_uuid()),
    )?;
    let binding = client.activity_coordinator_claim(CoordinatorClaimRequest {
        session_id,
        scope: scope.clone(),
        activity_id,
        agent_id,
        principal: AuthenticatedPrincipal::TrustedStdio,
        observed_at: timestamp(12)?,
    })?;
    let actor = ActivityCoordinatorActor::new(
        scope.workspace_id(),
        activity_id,
        binding.agent_id(),
        binding.revision(),
        AuthenticatedPrincipal::TrustedStdio,
        session_id,
    );
    Ok((agent_id, attached, actor))
}

fn create_wait_goal_and_focus(
    client: &ForgeControlClient,
    scope: &ResolvedWorkspaceScope,
    activity_id: ActivityId,
    agent_id: AgentInstanceId,
    agent_revision: AgentInstanceRevision,
    actor: ActivityCoordinatorActor,
    serial: u64,
) -> Result<GoalNodeAttribution, Box<dyn Error>> {
    let goal = RegisteredGoal::create(
        GoalId::from_uuid(id(0xF500 + u128::from(serial))),
        scope.workspace_id(),
        activity_id,
        GoalContract::new(
            GoalObjective::new("Observe one execution".to_owned())?,
            vec![GoalStatement::new(
                "The wait returns durable evidence".to_owned(),
            )?],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?,
        timestamp(13)?,
    );
    let _goal = client.goal_create(scope.clone(), actor, goal.clone())?;
    let node_id = DagNodeId::from_uuid(id(0xF600 + u128::from(serial)));
    let definition = DagNodeDefinition::new(
        node_id,
        DagNodeOrdinal::new(0)?,
        DagNodeTitle::new("Observe".to_owned())?,
        DagNodeObjective::new("Observe durable execution output".to_owned())?,
        vec![DagAcceptanceCriterion::new(
            "Evidence is readable".to_owned(),
        )?],
    )?;
    let dag_revision = DagRevision::new(
        DagRevisionId::from_uuid(id(0xF700 + u128::from(serial))),
        goal.id(),
        goal.revision(),
        DagRevisionNumber::INITIAL,
        None,
        vec![definition.clone()],
        Vec::new(),
        timestamp(14)?,
    )?;
    let node = RegisteredDagNode::create(
        goal.id(),
        DagRevisionNumber::INITIAL,
        definition,
        timestamp(14)?,
    );
    let draft = AgentDagDraft::new(dag_revision, vec![node.clone()], Vec::new())?;
    let plan = AgentDagPlanRequest::new(
        AgentDagPlanRequestId::from_uuid(id(0xF800 + u128::from(serial))),
        actor,
        GoalAttribution::new(goal.id(), goal.revision()),
        None,
        None,
        draft,
        AgentWorkUpdateId::from_uuid(id(0xF900 + u128::from(serial))),
        AgentWorkUpdateSequence::INITIAL,
        timestamp(14)?,
    );
    let _planned = client.agent_dag_plan_commit(AgentDagPlanCommitRequest {
        scope: scope.clone(),
        request: plan,
    })?;
    let active_node = client.dag_node_start(DagNodeStartRequest {
        scope: scope.clone(),
        activity_id,
        session_id: actor.session_id(),
        principal: AuthenticatedPrincipal::TrustedStdio,
        goal_id: goal.id(),
        expected_goal_revision: goal.revision(),
        expected_dag_revision: DagRevisionNumber::INITIAL,
        node_id,
        expected_revision: node.revision(),
        observed_at: timestamp(15)?,
    })?;
    let attribution = GoalNodeAttribution::new(
        goal.id(),
        goal.revision(),
        DagRevisionNumber::INITIAL,
        node_id,
        active_node.revision(),
    );
    let focus = AgentFocus::new(
        Some(GoalAttribution::new(goal.id(), goal.revision())),
        Some(DagRevisionNumber::INITIAL),
        Some(AgentFocusNode::new(node_id, active_node.revision())),
    )?;
    let _focused = client.agent_set_focus(AgentFocusRequest {
        scope: scope.clone(),
        activity_id,
        actor,
        agent_id,
        expected_revision: agent_revision,
        focus,
        observed_at: timestamp(15)?,
    })?;
    Ok(attribution)
}

fn seed_wait_execution(
    workspace: &WaitWorkspace,
    activity_id: ActivityId,
    owner: RuntimeInstanceId,
    authority: &AgentExecutionAuthorityRequest,
    serial: u64,
    program: &str,
    arguments: &[&str],
) -> Result<(ExecutionId, ExecutionRevision), Box<dyn Error>> {
    let execution_id = ExecutionId::from_uuid(id(0xFA00 + u128::from(serial)));
    let request = ExecutionRequest::new(
        ExecutionAttribution::new(execution_id, workspace.scope.workspace_id(), activity_id),
        ExecutionKind::Structured {
            program: ExecutionProgram::new(PathBuf::from(program))?,
            arguments: arguments
                .iter()
                .map(|argument| ExecutionArgument::new(OsString::from(*argument)))
                .collect::<Result<_, _>>()?,
        },
        None,
        ExecutionLimits::new(
            ExecutionTimeoutMillis::new(30_000)?,
            ExecutionOutputLimit::new(8_192)?,
        ),
        ExecutionPermissions::new(false, false, false),
    )?;
    let provenance = authority.provenance(execution_id);
    let begin_command = BeginExecution::from_request(
        &request,
        forge_execution::execution_request_digest(&request),
        timestamp(16)?,
    )
    .with_runtime_owner(owner)
    .with_provenance(provenance)
    .map_err(|_| "wait fixture provenance did not match execution")?;
    let existing_layout = WorkspaceStateLayout::inspect_existing(&workspace.workspace_root)?
        .ok_or("wait fixture Workspace state disappeared")?;
    let mut store = WorkspaceStore::open_existing(&existing_layout)?;
    let begin_record = store
        .begin_execution(&begin_command)
        .map_err(|error| format!("wait fixture begin execution: {error:?}"))?;
    let running = store
        .mark_execution_running(MarkExecutionRunning::new(
            execution_id,
            begin_record.record().revision(),
            timestamp(17)?,
        ))
        .map_err(|error| format!("wait fixture mark running: {error:?}"))?;
    drop(store);
    Ok((execution_id, running.revision()))
}

fn runtime_for(fixture: &WaitFixture) -> Result<CoordinatorRuntime, Box<dyn Error>> {
    let (runtime, _client) = runtime_and_client(fixture)?;
    Ok(runtime)
}

fn runtime_and_client(
    fixture: &WaitFixture,
) -> Result<(CoordinatorRuntime, ForgeExecutionCoordinatorClient), Box<dyn Error>> {
    runtime_and_client_with_control(fixture.workspace.client.clone())
}

fn runtime_and_client_with_control(
    control: ForgeControlClient,
) -> Result<(CoordinatorRuntime, ForgeExecutionCoordinatorClient), Box<dyn Error>> {
    let (sender, receiver) = mpsc::sync_channel(COORDINATOR_QUEUE_CAPACITY);
    let (cancellation_sender, cancellation_receiver) =
        mpsc::sync_channel(EXECUTION_WAIT_CANCELLATION_CAPACITY);
    let accepting = Arc::new(AtomicBool::new(true));
    let verification_cancellation = Arc::new(AtomicBool::new(false));
    let client = ForgeExecutionCoordinatorClient {
        sender,
        cancellation_sender,
        accepting: Arc::clone(&accepting),
        verification_cancellation: Arc::clone(&verification_cancellation),
        next_waiter_id: Arc::new(AtomicU64::new(1)),
        rust_ci_available: false,
    };
    let supervisor = forge_execution::ExecutionSupervisor::start(1)?;
    let runtime = CoordinatorRuntime::new(
        control,
        supervisor,
        receiver,
        cancellation_receiver,
        accepting,
        verification_cancellation,
        super::RustCiRuntimeMode::Disabled,
    );
    Ok((runtime, client))
}

fn install_pending_start_fixture(
    runtime: &mut CoordinatorRuntime,
    fixture: &WaitFixture,
    launch_kind: ExecutionLaunchKind,
) -> Result<
    (
        SupervisorStartIdentity,
        forge_workspace::ExistingWorkspaceStateLayout,
        ExecutionRequest,
    ),
    Box<dyn Error>,
> {
    install_pending_start_command_fixture(runtime, fixture, launch_kind, "/usr/bin/true", &[])
}

fn install_pending_start_command_fixture(
    runtime: &mut CoordinatorRuntime,
    fixture: &WaitFixture,
    launch_kind: ExecutionLaunchKind,
    program: &str,
    arguments: &[&str],
) -> Result<
    (
        SupervisorStartIdentity,
        forge_workspace::ExistingWorkspaceStateLayout,
        ExecutionRequest,
    ),
    Box<dyn Error>,
> {
    let before = fixture
        .workspace
        .client
        .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
        .ok_or("pending Start fixture execution disappeared")?;
    let request = ExecutionRequest::new(
        forge_domain::ExecutionAttribution::new(
            fixture.execution_id,
            fixture.workspace.scope.workspace_id(),
            fixture.authority.activity_id,
        ),
        ExecutionKind::Structured {
            program: ExecutionProgram::new(PathBuf::from(program))?,
            arguments: arguments
                .iter()
                .map(|argument| ExecutionArgument::new(OsString::from(*argument)))
                .collect::<Result<_, _>>()?,
        },
        None,
        ExecutionLimits::new(
            ExecutionTimeoutMillis::new(30_000)?,
            ExecutionOutputLimit::new(8_192)?,
        ),
        ExecutionPermissions::new(false, false, false),
    )?;
    assert_eq!(
        before.request_digest(),
        forge_execution::execution_request_digest(&request),
        "native Start identity must match the retained running row"
    );
    let layout = WorkspaceStateLayout::inspect_existing(&fixture.workspace.workspace_root)?
        .ok_or("pending Start fixture Workspace state disappeared")?;
    let native_identity = SupervisorStartIdentity::capture(&layout, &request, launch_kind, None)?;
    assert_eq!(native_identity.execution_id(), before.id());
    assert_eq!(native_identity.workspace_id(), before.workspace_id());
    assert_eq!(native_identity.activity_id(), before.activity_id());
    assert_eq!(native_identity.request_digest(), before.request_digest());
    let authorization = ExecutionAuthorizationRequest::new(
        fixture.execution_id,
        fixture.workspace.scope.workspace_id(),
        fixture.authority.activity_id,
        forge_execution::execution_request_digest(&request),
        ExecutionActionClass::DirectStructured,
        RequestedExecutionPermissions::new(request.permissions()),
    );
    let owner_identity = ExecutionStartIdentity {
        scope: fixture.workspace.scope.clone(),
        activity_id: fixture.authority.activity_id,
        runtime_instance_id: RuntimeInstanceId::from_uuid(id(0xFE00)),
        authorization_replay: StartAuthorizationReplayIdentity::Explicit {
            grant_id: ExecutionGrantId::from_uuid(fixture.execution_id.into_uuid()),
            grant_revision: ExecutionGrantRevision::INITIAL,
        },
        authorization_request: authorization,
        request: request.clone(),
        origin: super::ExecutionStartOriginIdentity::Direct { goal: None },
    };
    let owner = ActiveExecution {
        workspace_id: before.workspace_id(),
        activity_id: before.activity_id(),
        running: before,
        identity: owner_identity,
        native_identity: Some(native_identity),
        journal: journal_authority_for_fixture(fixture)?,
        terminal_journaled: false,
    };
    runtime.pending_start = Some(PendingStart::new(native_identity, owner));
    Ok((native_identity, layout, request))
}

fn journal_authority_for_fixture(
    fixture: &WaitFixture,
) -> Result<ExecutionJournalAuthority, Box<dyn Error>> {
    let layout = WorkspaceStateLayout::inspect_existing(&fixture.workspace.workspace_root)?
        .ok_or("wait fixture Workspace state disappeared")?;
    let store = WorkspaceStore::open_existing(&layout)?;
    let record = store
        .get_execution(fixture.execution_id)?
        .ok_or("wait fixture execution record disappeared")?;
    Ok(ExecutionJournalAuthority::capture(
        &fixture.workspace.scope,
        &layout,
        &store,
        &record,
    )?)
}

fn disable_wait_fixture_location(fixture: &WaitFixture) -> Result<(), Box<dyn Error>> {
    let registry_path = fixture.workspace.root.join("registry.sqlite3");
    let mut locations = LocationService::new(GlobalRegistry::open(&registry_path)?);
    let location_id = fixture.workspace.scope.locator().location_id();
    let location = locations
        .get_location(location_id)?
        .ok_or("wait fixture Location disappeared")?;
    locations.set_location_state(&forge_domain::SetLocationState::new(
        location_id,
        location.revision(),
        forge_domain::LocationState::Disabled,
        timestamp(20)?,
    ))?;
    Ok(())
}

fn read_wait_fixture_store(
    fixture: &WaitFixture,
) -> Result<(forge_domain::RegisteredExecution, ExecutionOutputRead), Box<dyn Error>> {
    let layout = WorkspaceStateLayout::inspect_existing(&fixture.workspace.workspace_root)?
        .ok_or("wait fixture Workspace state disappeared")?;
    let store = WorkspaceStore::open_existing(&layout)?;
    let record = store
        .get_execution(fixture.execution_id)?
        .ok_or("wait fixture execution disappeared")?;
    let output = store.read_execution_output_events(
        forge_domain::ExecutionOutputCursor::initial(fixture.execution_id),
        forge_domain::MAX_EXECUTION_OUTPUT_READ_BYTES,
        forge_domain::MAX_EXECUTION_OUTPUT_READ_EVENTS,
    )?;
    Ok((record, output))
}

struct MovedStateDirectory {
    original: PathBuf,
    backup: PathBuf,
    restored: bool,
}

fn read_wait_fixture_closure(
    fixture: &WaitFixture,
) -> Result<forge_domain::ExecutionNativeClosureFact, Box<dyn Error>> {
    let layout = WorkspaceStateLayout::inspect_existing(&fixture.workspace.workspace_root)?
        .ok_or("closure fixture state missing")?;
    let store = WorkspaceStore::open_existing(&layout)?;
    store
        .execution_native_closure_snapshot(fixture.execution_id)?
        .ok_or("closure snapshot missing")?
        .closure()
        .ok_or_else(|| "native closure was not durable".into())
}

impl MovedStateDirectory {
    fn move_from(workspace_root: &Path) -> Result<Self, Box<dyn Error>> {
        let original = workspace_root.join(".heterarchy-forge");
        let backup = workspace_root.join(".heterarchy-forge.stop-phase-backup");
        if backup.exists() {
            fs::remove_dir_all(&backup)?;
        }
        fs::rename(&original, &backup)?;
        Ok(Self {
            original,
            backup,
            restored: false,
        })
    }

    fn restore(&mut self) -> Result<(), Box<dyn Error>> {
        if !self.restored {
            fs::rename(&self.backup, &self.original)?;
            self.restored = true;
        }
        Ok(())
    }
}

impl Drop for MovedStateDirectory {
    fn drop(&mut self) {
        if !self.restored && self.backup.exists() && !self.original.exists() {
            let _ = fs::rename(&self.backup, &self.original);
        }
    }
}

fn begin_fixture_wait(
    client: &ForgeExecutionCoordinatorClient,
    fixture: &WaitFixture,
) -> Result<ExecutionWaitHandle, ForgeExecutionCoordinatorError> {
    client.begin_execution_wait_authorized(super::ExecutionWaitParameters::new(
        fixture.authority.clone(),
        fixture.execution_id,
        forge_domain::ExecutionOutputCursor::initial(fixture.execution_id),
        8_192,
        8,
        Duration::from_secs(30),
    ))
}

fn wait_request(
    fixture: &WaitFixture,
    deadline: Instant,
) -> (ExecutionWaitRequest, Arc<ExecutionWaitCompletionBridge>) {
    let completion = Arc::new(ExecutionWaitCompletionBridge::new());
    let completion_for_test = Arc::clone(&completion);
    let waiter_id = ExecutionWaiterId::new(NEXT_WAIT_REQUEST.fetch_add(1, Ordering::Relaxed))
        .unwrap_or(ExecutionWaiterId(NonZeroU64::MIN));
    (
        ExecutionWaitRequest {
            waiter_id,
            state: Arc::clone(&completion.state),
            authority: fixture.authority.clone(),
            id: fixture.execution_id,
            cursor: forge_domain::ExecutionOutputCursor::initial(fixture.execution_id),
            max_bytes: 8_192,
            max_events: 8,
            deadline,
            completion,
        },
        completion_for_test,
    )
}

fn pending_wait(
    request: ExecutionWaitRequest,
    baseline_state: ExecutionState,
    baseline_revision: ExecutionRevision,
) -> PendingExecutionWait {
    PendingExecutionWait {
        waiter_id: request.waiter_id,
        state: request.state,
        authority: request.authority,
        id: request.id,
        cursor: request.cursor,
        max_bytes: request.max_bytes,
        max_events: request.max_events,
        deadline: request.deadline,
        baseline_state,
        baseline_revision,
        completion: request.completion,
    }
}

fn output_event(
    execution_id: ExecutionId,
    bytes: &[u8],
) -> Result<ExecutionOutputEvent, Box<dyn Error>> {
    Ok(ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
        execution_id,
        ExecutionOutputSequence::INITIAL,
        ExecutionOutputStream::Stdout,
        bytes,
    )?))
}

#[test]
fn ack_readback_requires_exact_prefix_and_ack_key() -> Result<(), Box<dyn Error>> {
    let execution_id = ExecutionId::from_uuid(id(0xD500));
    let first = output_event(execution_id, b"first")?;
    let second = ExecutionOutputEvent::Chunk(ExecutionOutputChunk::new(
        execution_id,
        ExecutionOutputSequence::new(2)?,
        ExecutionOutputStream::Stdout,
        b"second",
    )?);
    let overlap = output_event(execution_id, b"different")?;
    let expected_key = first.key();
    assert_eq!(
        classify_ack_readback(
            std::slice::from_ref(&first),
            expected_key,
            &ExecutionOutputRead::new(vec![first.clone()]),
        ),
        AckReadback::Pending
    );
    assert_eq!(
        classify_ack_readback(
            std::slice::from_ref(&first),
            expected_key,
            &ExecutionOutputRead::empty_for(execution_id),
        ),
        AckReadback::Confirmed
    );
    assert_eq!(
        classify_ack_readback(
            std::slice::from_ref(&first),
            expected_key,
            &ExecutionOutputRead::new(vec![second.clone()]),
        ),
        AckReadback::Confirmed
    );
    assert_eq!(
        classify_ack_readback(
            std::slice::from_ref(&first),
            expected_key,
            &ExecutionOutputRead::new(vec![overlap]),
        ),
        AckReadback::Mismatch
    );
    assert_eq!(
        classify_ack_readback(
            std::slice::from_ref(&first),
            expected_key,
            &ExecutionOutputRead::new(vec![first.clone(), second]),
        ),
        AckReadback::Mismatch
    );
    Ok(())
}

#[test]
fn pending_start_reply_drop_adopts_exact_native_receipt_and_terminalizes()
-> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, _client) = runtime_and_client(&fixture)?;
    let (identity, layout, request) =
        install_pending_start_fixture(&mut runtime, &fixture, ExecutionLaunchKind::Baseline)?;
    let error = runtime
        .process_supervisor_start_result(Err(ExecutionSupervisorError::ReplyDropped))
        .err()
        .ok_or("reply loss must remain unknown to the coordinator")?;
    assert!(matches!(
        error,
        ForgeExecutionCoordinatorError::Supervisor(ExecutionSupervisorError::ReplyDropped)
    ));
    assert!(matches!(
        runtime
            .pending_start
            .as_ref()
            .map(|pending| pending.outcome),
        Some(PendingStartOutcome::Unknown)
    ));
    assert!(runtime.active.is_empty());
    assert!(runtime.launch_failure.is_none());
    assert_eq!(
        fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("running row disappeared")?
            .state(),
        ExecutionState::Running
    );

    let admitted = runtime.supervisor.client().start_execution_with_identity(
        identity,
        layout,
        request,
        ExecutionLaunchKind::Baseline,
        None,
        None,
    )?;
    assert_eq!(admitted, fixture.execution_id);
    runtime.progress_pending_start();
    assert!(runtime.pending_start.is_none());
    assert!(runtime.active.contains_key(&fixture.execution_id));

    let deadline = Instant::now() + Duration::from_secs(3);
    while runtime.active.contains_key(&fixture.execution_id) {
        runtime.poll_and_journal();
        if Instant::now() >= deadline {
            return Err("accepted pending Start did not terminalize".into());
        }
        thread::yield_now();
    }
    let durable = fixture
        .workspace
        .client
        .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
        .ok_or("terminal execution disappeared")?;
    assert_eq!(durable.state(), ExecutionState::Completed);
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

fn assert_changed_closure_mismatches(
    runtime: &CoordinatorRuntime,
    pending: &PendingTerminal,
    retained_closure: forge_domain::ExecutionNativeClosureFact,
) -> Result<(), Box<dyn Error>> {
    let changed_closure = forge_domain::ExecutionNativeClosureFact::from_parts(
        forge_domain::ExecutionNativeClosureFactParts {
            attribution: retained_closure.attribution(),
            request_digest: retained_closure.request_digest(),
            before_revision: retained_closure.before_revision(),
            after_revision: retained_closure.after_revision(),
            output_cursor: retained_closure.output_cursor(),
            launch: retained_closure.launch(),
            runtime: retained_closure.runtime(),
            process: forge_domain::NativeClosureProcess::NoChildSpawned,
            observed_at: retained_closure.observed_at(),
        },
    )?;
    let resolved = pending.resolved().ok_or("resolved terminal missing")?;
    assert_eq!(
        runtime.control.execution_journal_reconcile_terminal(
            &resolved.journal,
            &resolved.before,
            &resolved.command,
            Some(changed_closure),
        )?,
        JournalReadback::Mismatch
    );

    Ok(())
}

fn confirm_terminal_after_dropped_write(
    runtime: &mut CoordinatorRuntime,
    pending: &mut PendingTerminal,
    progress: &mut JournalProgress,
) -> Result<(), Box<dyn Error>> {
    let original_control = runtime.control.clone();
    let (control, requests) = ForgeControlClient::journal_test_channel(1);
    runtime.control = control;
    let owner = thread::spawn(move || -> Result<(), String> {
        let ForgeControlRequest::ExecutionJournalComplete {
            authority,
            command,
            closure,
            response,
        } = requests.recv().map_err(|error| error.to_string())?
        else {
            return Err("expected native closure terminal write".to_owned());
        };
        let _record = ForgeControl::execution_journal_complete(&authority, &command, closure)
            .map_err(|error| error.to_string())?;
        drop(response);
        let ForgeControlRequest::ExecutionJournalReconcileTerminal {
            authority,
            before,
            command,
            closure,
            response,
        } = requests.recv().map_err(|error| error.to_string())?
        else {
            return Err("expected native closure exact readback".to_owned());
        };
        response
            .send(ForgeControl::execution_journal_reconcile_terminal(
                &authority, &before, &command, closure,
            ))
            .map_err(|error| error.to_string())?;
        Ok(())
    });
    assert!(matches!(
        runtime.write_terminal(pending),
        Err(ControlClientError::ResponseDropped)
    ));
    pending.state = JournalWorkState::Readback;
    let resolved = pending.resolved().ok_or("resolved terminal missing")?;
    assert_eq!(
        runtime.control.execution_journal_reconcile_terminal(
            &resolved.journal,
            &resolved.before,
            &resolved.command,
            resolved.closure,
        )?,
        JournalReadback::Confirmed
    );
    owner
        .join()
        .map_err(|_| "native terminal proxy panicked")?
        .map_err(std::io::Error::other)?;
    runtime.control = original_control;
    pending.state = JournalWorkState::Confirmed;
    runtime.mark_terminal_confirmed(pending, progress);
    Ok(())
}

#[test]
fn terminal_sql_is_counted_once_before_lost_ack_release() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, _client) = runtime_and_client(&fixture)?;
    let (identity, layout, request) =
        install_pending_start_fixture(&mut runtime, &fixture, ExecutionLaunchKind::Baseline)?;
    runtime.supervisor.client().start_execution_with_identity(
        identity,
        layout,
        request,
        ExecutionLaunchKind::Baseline,
        None,
        None,
    )?;
    runtime.progress_pending_start();
    assert!(runtime.pending_start.is_none());

    let deadline = Instant::now() + Duration::from_secs(3);
    let event = loop {
        if let Some(event) = runtime
            .supervisor
            .client()
            .peek_terminal_events(MAX_TERMINAL_BACKLOG)?
            .into_iter()
            .find(|event| event.identity() == identity)
        {
            break event;
        }
        if Instant::now() >= deadline {
            return Err("terminal event did not arrive for coordinator seam".into());
        }
        thread::yield_now();
    };
    let mut pending = PendingTerminal::new(event.clone());
    runtime.prepare_terminal(&mut pending)?;
    let original_observed_at = pending
        .resolved()
        .ok_or("terminal command was not prepared")?
        .command
        .observed_at();
    let mut progress = JournalProgress::default();
    confirm_terminal_after_dropped_write(&mut runtime, &mut pending, &mut progress)?;
    assert_eq!(runtime.terminal_records, 1);
    assert_eq!(progress.execution_ids, vec![fixture.execution_id]);

    let durable = fixture
        .workspace
        .client
        .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
        .ok_or("durable terminal execution disappeared")?;
    assert_eq!(durable.state(), ExecutionState::Completed);
    let retained_closure = pending
        .resolved()
        .and_then(|r| r.closure)
        .ok_or("native closure missing before ACK")?;
    assert_eq!(read_wait_fixture_closure(&fixture)?, retained_closure);
    assert_changed_closure_mismatches(&runtime, &pending, retained_closure)?;

    // Consume the native event before the coordinator's ACK call. This
    // is the durable-readback half of a lost ACK reply: the coordinator
    // must settle the retained owner without rewriting or recounting SQL.
    assert!(
        runtime
            .supervisor
            .client()
            .acknowledge_terminal_event(&event.key(), &event.identity())?
    );
    assert!(matches!(
        runtime.advance_terminal_ack(&mut pending),
        TerminalStep::Back
    ));
    assert!(matches!(
        pending.kind,
        super::PendingTerminalKind::SupervisorEvent {
            ack: TerminalAckPhase::Observe,
            ..
        }
    ));
    assert!(matches!(
        runtime.advance_terminal_ack(&mut pending),
        TerminalStep::Done
    ));
    assert!(matches!(
        pending.kind,
        super::PendingTerminalKind::SupervisorEvent {
            ack: TerminalAckPhase::Settled,
            ..
        }
    ));
    assert_eq!(read_wait_fixture_closure(&fixture)?, retained_closure);
    assert_eq!(runtime.terminal_records, 1);
    assert_eq!(
        pending
            .resolved()
            .ok_or("terminal command disappeared")?
            .command
            .observed_at(),
        original_observed_at
    );

    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn terminal_peek_deduplicates_and_queue_full_preserves_write_phase() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, _client) = runtime_and_client(&fixture)?;
    let (identity, layout, request) =
        install_pending_start_fixture(&mut runtime, &fixture, ExecutionLaunchKind::Baseline)?;
    runtime.supervisor.client().start_execution_with_identity(
        identity,
        layout,
        request,
        ExecutionLaunchKind::Baseline,
        None,
        None,
    )?;
    runtime.progress_pending_start();
    assert!(runtime.pending_start.is_none());

    let deadline = Instant::now() + Duration::from_secs(3);
    while runtime.terminal_backlog.is_empty() {
        runtime.drain_terminal_events();
        if Instant::now() >= deadline {
            return Err("terminal event did not arrive for dedup seam".into());
        }
        thread::yield_now();
    }
    assert_eq!(runtime.terminal_backlog.len(), 1);
    runtime.drain_terminal_events();
    assert_eq!(runtime.terminal_backlog.len(), 1);

    let mut pending = runtime
        .terminal_backlog
        .pop_front()
        .ok_or("deduplicated terminal event disappeared")?;
    let (blocked_control, _blocked_requests) = ForgeControlClient::journal_test_channel(0);
    runtime.control = blocked_control;
    let mut progress = JournalProgress::default();
    assert!(matches!(
        runtime.advance_terminal(&mut pending, &mut progress),
        TerminalStep::Back
    ));
    assert!(!runtime.journal_failed);
    assert_eq!(pending.state, JournalWorkState::Write);

    runtime.control = fixture.workspace.client.clone();
    runtime.terminal_backlog.push_back(pending);
    let settle_deadline = Instant::now() + Duration::from_secs(3);
    while runtime.active.contains_key(&fixture.execution_id) {
        runtime.poll_and_journal();
        if runtime.journal_failed {
            return Err("terminal QueueFull retry failed closed unexpectedly".into());
        }
        if Instant::now() >= settle_deadline {
            return Err("terminal QueueFull retry did not settle".into());
        }
        thread::yield_now();
    }
    assert_eq!(runtime.terminal_records, 1);
    assert_eq!(
        fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("durable terminal execution disappeared")?
            .state(),
        ExecutionState::Completed
    );
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn closed_terminal_ack_retains_durable_owner() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, _client) = runtime_and_client(&fixture)?;
    let (identity, layout, request) =
        install_pending_start_fixture(&mut runtime, &fixture, ExecutionLaunchKind::Baseline)?;
    runtime.supervisor.client().start_execution_with_identity(
        identity,
        layout,
        request,
        ExecutionLaunchKind::Baseline,
        None,
        None,
    )?;
    runtime.progress_pending_start();
    assert!(runtime.pending_start.is_none());

    let deadline = Instant::now() + Duration::from_secs(3);
    let event = loop {
        if let Some(event) = runtime
            .supervisor
            .client()
            .peek_terminal_events(MAX_TERMINAL_BACKLOG)?
            .into_iter()
            .find(|event| event.identity() == identity)
        {
            break event;
        }
        if Instant::now() >= deadline {
            return Err("terminal event did not arrive for closed-ACK seam".into());
        }
        thread::yield_now();
    };
    let mut pending = PendingTerminal::new(event);
    runtime.prepare_terminal(&mut pending)?;
    runtime.write_terminal(&pending)?;
    pending.state = JournalWorkState::Confirmed;
    let mut progress = JournalProgress::default();
    runtime.mark_terminal_confirmed(&mut pending, &mut progress);
    assert_eq!(runtime.terminal_records, 1);

    let _report = runtime.supervisor.shutdown()?;
    assert!(matches!(
        runtime.advance_terminal_ack(&mut pending),
        TerminalStep::FrontAndStop
    ));
    assert!(runtime.journal_failed);
    assert!(matches!(
        pending.kind,
        super::PendingTerminalKind::SupervisorEvent {
            ack: TerminalAckPhase::Ready,
            ..
        }
    ));
    assert_eq!(runtime.terminal_records, 1);
    assert_eq!(
        fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("durable terminal execution disappeared")?
            .state(),
        ExecutionState::Completed
    );

    drop(runtime);
    fixture.finish()?;
    Ok(())
}

#[test]
fn pending_start_native_rejection_journals_before_receipt_ack() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, _client) = runtime_and_client(&fixture)?;
    let (identity, layout, request) =
        install_pending_start_fixture(&mut runtime, &fixture, ExecutionLaunchKind::RustCi)?;
    let native_error = runtime
        .supervisor
        .client()
        .start_execution_with_identity(
            identity,
            layout,
            request,
            ExecutionLaunchKind::RustCi,
            None,
            None,
        )
        .err()
        .ok_or("missing Rust CI capability must be a native rejection")?;
    assert!(matches!(
        &native_error,
        ExecutionSupervisorError::Execution(_)
    ));
    let processed = runtime.process_supervisor_start_result(Err(native_error));
    assert!(processed.is_err());
    assert!(runtime.pending_start.is_none());
    assert!(runtime.launch_failure.is_none());
    assert!(runtime.active.is_empty());
    let durable = fixture
        .workspace
        .client
        .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
        .ok_or("rejected execution disappeared")?;
    assert_eq!(durable.state(), ExecutionState::Failed);
    assert_eq!(
        durable.failure_code(),
        Some(ExecutionFailureCode::Admission)
    );
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn rejected_pending_start_ack_loss_reuses_confirmed_failure_command() -> Result<(), Box<dyn Error>>
{
    let fixture = WaitFixture::new()?;
    let (mut runtime, _client) = runtime_and_client(&fixture)?;
    let (_identity, _layout, _request) =
        install_pending_start_fixture(&mut runtime, &fixture, ExecutionLaunchKind::Baseline)?;
    runtime.launch_failure = Some(fixture_launch_failure(&fixture)?);
    if let Some(pending) = runtime.pending_start.as_mut() {
        pending.outcome = PendingStartOutcome::Rejected {
            failure_code: ExecutionFailureCode::ProcessSpawn,
            journal_confirmed: false,
            ack: PendingStartAckPhase::Ready,
        };
    }
    assert!(runtime.flush_launch_failure());
    let confirmed_at = timestamp(50)?;
    assert!(runtime.launch_failure.is_none());
    assert_eq!(
        fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("rejected execution disappeared")?
            .timestamps()
            .updated_at(),
        confirmed_at
    );
    if let Some(pending) = runtime.pending_start.as_mut() {
        pending.outcome = PendingStartOutcome::Rejected {
            failure_code: ExecutionFailureCode::ProcessSpawn,
            journal_confirmed: true,
            ack: PendingStartAckPhase::Ready,
        };
    }
    let ack_loss: Result<bool, ExecutionSupervisorError> =
        Err(ExecutionSupervisorError::ReplyDropped);
    runtime.process_pending_start_ack_result(&ack_loss);
    assert!(matches!(
        runtime
            .pending_start
            .as_ref()
            .map(|pending| pending.outcome),
        Some(PendingStartOutcome::Rejected {
            journal_confirmed: true,
            ack: PendingStartAckPhase::Observe,
            ..
        })
    ));
    assert!(runtime.launch_failure.is_none());
    runtime.progress_pending_start();
    assert!(runtime.pending_start.is_none());
    assert_eq!(
        fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("rejected execution disappeared after ACK readback")?
            .timestamps()
            .updated_at(),
        confirmed_at
    );
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn scoped_stop_waits_for_unknown_pending_start_with_missing_receipt() -> Result<(), Box<dyn Error>>
{
    let fixture = WaitFixture::new()?;
    let (mut runtime, _client) = runtime_and_client(&fixture)?;
    let (_identity, _layout, _request) =
        install_pending_start_fixture(&mut runtime, &fixture, ExecutionLaunchKind::Baseline)?;
    let result = runtime.stop_activity_and_journal(
        fixture.workspace.scope.workspace_id(),
        fixture.authority.activity_id,
    );
    assert!(matches!(
        result,
        Err(ForgeExecutionCoordinatorError::JournalTimeout)
    ));
    assert!(matches!(
        runtime
            .pending_start
            .as_ref()
            .map(|pending| pending.outcome),
        Some(PendingStartOutcome::Unknown)
    ));
    assert!(runtime.launch_failure.is_none());
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

fn stop_runtime(runtime: &mut CoordinatorRuntime) -> Result<(), Box<dyn Error>> {
    runtime.resolve_waiters_as_closed();
    let _report = runtime.supervisor.shutdown()?;
    Ok(())
}

fn standalone_wait_handle() -> (ExecutionWaitHandle, Arc<ExecutionWaitCompletionBridge>) {
    let completion = Arc::new(ExecutionWaitCompletionBridge::new());
    let (cancellation_sender, _cancellation_receiver) = mpsc::sync_channel(1);
    let (wake_sender, _wake_receiver) = mpsc::sync_channel(1);
    let handle = ExecutionWaitHandle {
        waiter_id: ExecutionWaiterId(NonZeroU64::MIN),
        completion: Arc::clone(&completion),
        cancellation_sender,
        wake_sender,
    };
    (handle, completion)
}

fn sample_wait_result() -> ExecutionWaitResult {
    ExecutionWaitResult::new(
        ExecutionOutputRead::empty_for(ExecutionId::from_uuid(id(0xD301))),
        ExecutionState::Running,
        ExecutionRevision::INITIAL,
        false,
        true,
    )
}

struct CountingWake {
    wakes: Arc<AtomicU64>,
}

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }
}

struct PanicWake;

impl Wake for PanicWake {
    fn wake(self: Arc<Self>) {
        std::panic::resume_unwind(Box::new("test waker panic"));
    }
}

#[test]
fn exact_discovered_verification_commands_require_rust_ci() -> Result<(), Box<dyn Error>> {
    for target in ["ci", "rules", "check", "test", "doctor"] {
        let exact = start_request(
            forge_domain::ExecutionActionClass::DiscoveredProjectCommand,
            &format!("make:{target}"),
            RUST_CI_PROGRAM,
            target,
            ExecutionPermissions::new(true, false, false),
        )?;
        assert!(matches!(
            derive_launch_kind_parts(
                exact.authorization_request.action(),
                &exact.request,
                &exact.origin,
                None,
            ),
            Err(ForgeExecutionCoordinatorError::RustCiCapabilityMissing)
        ));
    }

    let different_command = start_request(
        forge_domain::ExecutionActionClass::DiscoveredProjectCommand,
        "make:package",
        RUST_CI_PROGRAM,
        "package",
        ExecutionPermissions::new(true, false, false),
    )?;
    assert!(matches!(
        derive_launch_kind_parts(
            different_command.authorization_request.action(),
            &different_command.request,
            &different_command.origin,
            None,
        ),
        Err(ForgeExecutionCoordinatorError::RustCiCommandMismatch)
    ));

    let different_program = start_request(
        forge_domain::ExecutionActionClass::DiscoveredProjectCommand,
        "make:ci",
        "/usr/bin/true",
        "ci",
        ExecutionPermissions::new(true, false, false),
    )?;
    assert!(matches!(
        derive_launch_kind_parts(
            different_program.authorization_request.action(),
            &different_program.request,
            &different_program.origin,
            None,
        ),
        Err(ForgeExecutionCoordinatorError::RustCiCommandMismatch)
    ));
    Ok(())
}

#[test]
fn baseline_direct_structured_request_does_not_require_rust_ci() -> Result<(), Box<dyn Error>> {
    let direct = start_request(
        forge_domain::ExecutionActionClass::DirectStructured,
        "make:ci",
        "/usr/bin/true",
        "ok",
        ExecutionPermissions::new(false, false, false),
    )?;
    assert_eq!(
        derive_launch_kind_parts(
            direct.authorization_request.action(),
            &direct.request,
            &direct.origin,
            None,
        )?,
        ExecutionLaunchKind::Baseline
    );
    Ok(())
}

#[test]
fn verification_cancellation_is_separate_from_accepting_state() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, client) = runtime_and_client(&fixture)?;
    assert!(client.accepting.load(Ordering::Acquire));
    assert!(!client.verification_cancellation.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(
        &client.verification_cancellation,
        &runtime.verification_cancellation
    ));
    client
        .verification_cancellation
        .store(true, Ordering::Release);
    assert!(runtime.verification_cancellation.load(Ordering::Acquire));
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn coordinator_wait_wakes_after_durable_output_progress() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let mut runtime = runtime_for(&fixture)?;
    let deadline = Instant::now()
        .checked_add(std::time::Duration::from_secs(5))
        .ok_or("wait deadline overflow")?;
    let (request, completion) = wait_request(&fixture, deadline);
    runtime.handle_execution_wait(request);
    assert_eq!(runtime.waiters.len(), 1);

    let event = output_event(fixture.execution_id, b"durable\n")?;
    fixture
        .workspace
        .client
        .execution_output_append_batch(fixture.workspace.scope.clone(), vec![event])?;
    let mut progress = JournalProgress::default();
    progress.record(fixture.execution_id);
    runtime.service_waiters(&progress);

    let result = completion.wait()?;
    assert!(result.changed());
    assert!(!result.timed_out());
    assert_eq!(result.state(), ExecutionState::Running);
    assert_eq!(result.output().events().len(), 1);
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn coordinator_wait_wakes_after_durable_terminal_progress() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let mut runtime = runtime_for(&fixture)?;
    let deadline = Instant::now()
        .checked_add(std::time::Duration::from_secs(5))
        .ok_or("wait deadline overflow")?;
    let (request, completion) = wait_request(&fixture, deadline);
    runtime.handle_execution_wait(request);
    assert_eq!(runtime.waiters.len(), 1);

    let terminal = fixture.workspace.client.execution_fail(
        fixture.workspace.scope.clone(),
        forge_domain::FailExecution::new(
            fixture.execution_id,
            fixture.running_revision,
            timestamp(18)?,
            ExecutionFailureCode::Supervision,
        ),
    )?;
    assert_eq!(terminal.state(), ExecutionState::Failed);
    let mut progress = JournalProgress::default();
    progress.record(fixture.execution_id);
    runtime.service_waiters(&progress);

    let result = completion.wait()?;
    assert!(result.changed());
    assert!(!result.timed_out());
    assert_eq!(result.state(), ExecutionState::Failed);
    assert_eq!(result.revision(), terminal.revision());
    assert_eq!(
        result.output().terminal_state(),
        Some(ExecutionState::Failed)
    );
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn dropped_journal_reply_after_durable_output_reconciles_and_releases_coordinator()
-> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new_output()?;
    let (mut runtime, journal_owner, committed_rx, _release_tx, _keepalive) =
        scripted_dropped_output_runtime(&fixture, 1, true, false)?;

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut progress = JournalProgress::default();
    loop {
        runtime.poll_and_persist_output(&mut progress);
        if let Ok(result) = committed_rx.try_recv() {
            result.map_err(|error| format!("durable journal output failed: {error:?}"))?;
            break;
        }
        if Instant::now() >= deadline {
            return Err("durable output journal request was not admitted".into());
        }
        thread::yield_now();
    }
    assert!(!runtime.journal_failed);
    assert!(!progress.contains(fixture.execution_id));

    let readback_deadline = Instant::now() + Duration::from_secs(3);
    while runtime.pending_output.is_some() && !runtime.journal_failed {
        runtime.poll_and_persist_output(&mut progress);
        if Instant::now() >= readback_deadline {
            return Err("output journal readback did not converge".into());
        }
        thread::yield_now();
    }
    assert!(!runtime.journal_failed);
    assert!(runtime.pending_output.is_none());
    assert!(progress.contains(fixture.execution_id));
    journal_owner
        .join()
        .map_err(|_| "journal owner thread panicked")?;

    let output = fixture.workspace.client.execution_output_read(
        fixture.workspace.scope.clone(),
        ExecutionOutputCursor::initial(fixture.execution_id),
        forge_domain::MAX_EXECUTION_OUTPUT_READ_BYTES,
        forge_domain::MAX_EXECUTION_OUTPUT_READ_EVENTS,
    )?;
    assert!(!output.events().is_empty());
    runtime.control = fixture.workspace.client.clone();
    let terminal_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let _progress = runtime.poll_and_journal();
        let durable = fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("durable execution disappeared")?;
        if durable.state().is_terminal() && !runtime.active.contains_key(&fixture.execution_id) {
            break;
        }
        if Instant::now() >= terminal_deadline {
            return Err("supervisor terminal did not reconcile".into());
        }
        thread::yield_now();
    }
    assert!(!runtime.journal_failed);
    let durable = fixture
        .workspace
        .client
        .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
        .ok_or("durable execution disappeared")?;
    assert_eq!(durable.state(), ExecutionState::Completed);

    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

type ScriptedDroppedOutput = (
    CoordinatorRuntime,
    thread::JoinHandle<()>,
    mpsc::Receiver<Result<(), crate::ControlError>>,
    Option<mpsc::SyncSender<()>>,
    mpsc::SyncSender<CoordinatorRequest>,
);

struct ScriptedOutputSetup {
    authority: ExecutionJournalAuthority,
    before: forge_domain::RegisteredExecution,
    layout: forge_workspace::ExistingWorkspaceStateLayout,
    request: ExecutionRequest,
    identity: ExecutionStartIdentity,
}

fn scripted_output_setup(fixture: &WaitFixture) -> Result<ScriptedOutputSetup, Box<dyn Error>> {
    let authority = journal_authority_for_fixture(fixture)?;
    let before = fixture
        .workspace
        .client
        .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
        .ok_or("wait fixture execution record disappeared")?;
    let layout = WorkspaceStateLayout::inspect_existing(&fixture.workspace.workspace_root)?
        .ok_or("wait fixture Workspace state disappeared")?;
    let request = ExecutionRequest::new(
        ExecutionAttribution::new(
            fixture.execution_id,
            fixture.workspace.scope.workspace_id(),
            fixture.authority.activity_id,
        ),
        ExecutionKind::Structured {
            program: ExecutionProgram::new(PathBuf::from("/usr/bin/printf"))?,
            arguments: vec![ExecutionArgument::new(OsString::from("durable-output"))?],
        },
        None,
        ExecutionLimits::new(
            ExecutionTimeoutMillis::new(30_000)?,
            ExecutionOutputLimit::new(8_192)?,
        ),
        ExecutionPermissions::new(false, false, false),
    )?;
    let authorization = ExecutionAuthorizationRequest::new(
        fixture.execution_id,
        fixture.workspace.scope.workspace_id(),
        fixture.authority.activity_id,
        forge_execution::execution_request_digest(&request),
        ExecutionActionClass::DirectStructured,
        RequestedExecutionPermissions::new(request.permissions()),
    );
    let start = ExecutionCoordinatorStartRequest::new_explicit(
        fixture.workspace.scope.clone(),
        fixture.authority.activity_id,
        RuntimeInstanceId::from_uuid(id(0xFB00)),
        ExecutionGrantId::from_uuid(id(0xFB01)),
        ExecutionGrantRevision::INITIAL,
        authorization,
        request.clone(),
        super::ExecutionStartOrigin::Direct { goal: None },
    );
    Ok(ScriptedOutputSetup {
        authority,
        before,
        layout,
        request,
        identity: ExecutionStartIdentity::from_request(&start),
    })
}

fn spawn_scripted_output_journal_owner(
    requests: mpsc::Receiver<ForgeControlRequest>,
    committed_tx: mpsc::SyncSender<Result<(), crate::ControlError>>,
    release_rx: mpsc::Receiver<()>,
    service_readback: bool,
    delay_readback: bool,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let Ok(ForgeControlRequest::ExecutionJournalOutput {
            authority,
            events,
            response,
        }) = requests.recv()
        else {
            return;
        };
        let result = ForgeControl::execution_journal_output(&authority, events);
        let _ = committed_tx.send(result);
        drop(response);
        if !service_readback {
            return;
        }
        if delay_readback {
            let _ = release_rx.recv();
        }
        let Ok(ForgeControlRequest::ExecutionJournalReconcileOutput {
            authority,
            before,
            events,
            response,
        }) = requests.recv()
        else {
            return;
        };
        let result = ForgeControl::execution_journal_reconcile_output(&authority, &before, &events);
        let _ = response.send(result);
    })
}

fn scripted_dropped_output_runtime(
    fixture: &WaitFixture,
    capacity: usize,
    service_readback: bool,
    delay_readback: bool,
) -> Result<ScriptedDroppedOutput, Box<dyn Error>> {
    let ScriptedOutputSetup {
        authority,
        before,
        layout,
        request,
        identity,
    } = scripted_output_setup(fixture)?;
    let (control, requests) = ForgeControlClient::journal_test_channel(capacity);
    let (committed_tx, committed_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let journal_owner = spawn_scripted_output_journal_owner(
        requests,
        committed_tx,
        release_rx,
        service_readback,
        delay_readback,
    );
    let (mut runtime, client) = runtime_and_client_with_control(control)?;
    let keepalive = client.sender.clone();
    let native_identity =
        SupervisorStartIdentity::capture(&layout, &request, ExecutionLaunchKind::Baseline, None)?;
    runtime
        .supervisor
        .client()
        .start_execution(layout, request)?;
    if !runtime
        .supervisor
        .client()
        .acknowledge_start(&native_identity)?
    {
        return Err("scripted output Start receipt was not acknowledged".into());
    }
    runtime.active.insert(
        fixture.execution_id,
        ActiveExecution {
            workspace_id: fixture.workspace.scope.workspace_id(),
            activity_id: fixture.authority.activity_id,
            running: before,
            identity,
            native_identity: Some(native_identity),
            journal: authority,
            terminal_journaled: false,
        },
    );
    Ok((
        runtime,
        journal_owner,
        committed_rx,
        delay_readback.then_some(release_tx),
        keepalive,
    ))
}

#[test]
fn dropped_journal_reply_with_closed_owner_remains_unknown() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new_output()?;
    let (mut runtime, journal_owner, committed_rx, _release_tx, _keepalive) =
        scripted_dropped_output_runtime(&fixture, 1, false, false)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut progress = JournalProgress::default();
    loop {
        runtime.poll_and_persist_output(&mut progress);
        if let Ok(result) = committed_rx.try_recv() {
            result.map_err(|error| format!("durable journal output failed: {error:?}"))?;
            break;
        }
        if Instant::now() >= deadline {
            return Err("durable output journal request was not admitted".into());
        }
        thread::yield_now();
    }
    journal_owner
        .join()
        .map_err(|_| "journal owner thread panicked")?;
    assert!(!runtime.journal_failed);
    assert!(runtime.pending_output.is_some());

    runtime.poll_and_persist_output(&mut progress);
    assert!(runtime.journal_failed);
    let first = runtime
        .first_journal_failure
        .ok_or("first failure missing")?;
    assert_eq!(first.stage, JournalFailureStage::OutputReadback);
    assert_eq!(first.code, Some(crate::ControlErrorCode::WorkerClosed));
    runtime.latch_journal_failure(JournalFailureStage::OutputWrite, None);
    assert_eq!(runtime.first_journal_failure, Some(first));
    assert!(runtime.pending_output.is_some());
    assert_eq!(
        fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("running execution disappeared after journal-owner loss")?
            .state(),
        ExecutionState::Running
    );
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn output_readback_queue_full_keeps_readback_until_owner_recovers() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new_output()?;
    let (mut runtime, journal_owner, committed_rx, release_tx, _keepalive) =
        scripted_dropped_output_runtime(&fixture, 0, true, true)?;
    let release_tx = release_tx.ok_or("readback gate was not created")?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut progress = JournalProgress::default();
    loop {
        runtime.poll_and_persist_output(&mut progress);
        if let Ok(result) = committed_rx.try_recv() {
            result.map_err(|error| format!("durable journal output failed: {error:?}"))?;
            break;
        }
        if Instant::now() >= deadline {
            return Err("durable output journal request was not admitted".into());
        }
        thread::yield_now();
    }
    assert!(!runtime.journal_failed);
    assert!(runtime.pending_output.is_some());
    runtime.poll_and_persist_output(&mut progress);
    assert!(!runtime.journal_failed);
    assert!(runtime.pending_output.is_some());
    let pending = runtime
        .pending_output
        .as_ref()
        .ok_or("output prefix was unexpectedly released")?;
    assert_eq!(pending.groups[0].state, JournalWorkState::Readback);

    release_tx.send(())?;
    let readback_deadline = Instant::now() + Duration::from_secs(3);
    while runtime.pending_output.is_some() && !runtime.journal_failed {
        runtime.poll_and_persist_output(&mut progress);
        if Instant::now() >= readback_deadline {
            return Err("output journal readback did not recover".into());
        }
        thread::yield_now();
    }
    assert!(!runtime.journal_failed);
    assert!(runtime.pending_output.is_none());
    journal_owner
        .join()
        .map_err(|_| "journal owner thread panicked")?;
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

fn fixture_launch_failure(fixture: &WaitFixture) -> Result<super::PendingTerminal, Box<dyn Error>> {
    let before = fixture
        .workspace
        .client
        .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
        .ok_or("launch fixture execution disappeared")?;
    let command = forge_domain::FailExecution::new(
        before.id(),
        before.revision(),
        timestamp(50)?,
        forge_domain::ExecutionFailureCode::ProcessSpawn,
    );
    Ok(super::PendingTerminal::launch_failure(
        before.id(),
        journal_authority_for_fixture(fixture)?,
        before,
        command,
        None,
    ))
}

#[test]
fn scoped_stop_confirms_launch_failure_even_without_a_child() -> Result<(), Box<dyn Error>> {
    for activity_only in [false, true] {
        let fixture = WaitFixture::new()?;
        let mut runtime = runtime_for(&fixture)?;
        runtime.launch_failure = Some(fixture_launch_failure(&fixture)?);
        let cancelled = if activity_only {
            runtime.stop_activity_and_journal(
                fixture.workspace.scope.workspace_id(),
                fixture.authority.activity_id,
            )?
        } else {
            runtime.stop_workspace_and_journal(fixture.workspace.scope.workspace_id())?
        };
        let confirmed = runtime.launch_failure.is_none();
        let durable = fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("scoped stop execution missing")?;
        stop_runtime(&mut runtime)?;
        fixture.finish()?;
        assert_eq!(cancelled, 0);
        assert!(
            confirmed,
            "zero-child scoped stop dropped its matching journal wait"
        );
        assert_eq!(durable.state(), ExecutionState::Failed);
        assert_eq!(durable.timestamps().updated_at(), timestamp(50)?);
    }
    Ok(())
}

#[test]
fn disabled_location_stop_phases_cancel_and_journal_real_child() -> Result<(), Box<dyn Error>> {
    #[derive(Clone, Copy)]
    enum StopKind {
        Workspace,
        Activity,
        All,
    }

    const SCRIPT: &str = "printf 'stop-phase-ready\\n'; exec /bin/sleep 60";
    for kind in [StopKind::Workspace, StopKind::Activity, StopKind::All] {
        let fixture = WaitFixture::new_with_command("/bin/sh", &["-c", SCRIPT])?;
        let mut runtime = runtime_for(&fixture)?;
        let (identity, layout, request) = install_pending_start_command_fixture(
            &mut runtime,
            &fixture,
            ExecutionLaunchKind::Baseline,
            "/bin/sh",
            &["-c", SCRIPT],
        )?;
        runtime.supervisor.client().start_execution_with_identity(
            identity,
            layout,
            request,
            ExecutionLaunchKind::Baseline,
            None,
            None,
        )?;
        runtime.progress_pending_start();
        assert!(runtime.pending_start.is_none());

        let expected_output = b"stop-phase-ready\n";
        let output_deadline = Instant::now() + Duration::from_secs(3);
        loop {
            runtime.poll_and_journal();
            let (_record, output) = read_wait_fixture_store(&fixture)?;
            if output.events().iter().any(|event| {
                matches!(
                    event,
                    ExecutionOutputEvent::Chunk(chunk) if chunk.bytes() == expected_output
                )
            }) {
                break;
            }
            if runtime.journal_failed {
                return Err("durable pre-stop output journaling failed".into());
            }
            if Instant::now() >= output_deadline {
                return Err("real child output did not become durable before stop".into());
            }
            thread::yield_now();
        }

        disable_wait_fixture_location(&fixture)?;
        let stop_result = match kind {
            StopKind::Workspace => {
                runtime.stop_workspace_and_journal(fixture.workspace.scope.workspace_id())
            }
            StopKind::Activity => runtime.stop_activity_and_journal(
                fixture.workspace.scope.workspace_id(),
                fixture.authority.activity_id,
            ),
            StopKind::All => runtime.stop_all_and_journal(),
        };
        assert_eq!(stop_result?, 1);

        let (record, output) = read_wait_fixture_store(&fixture)?;
        assert_eq!(record.state(), ExecutionState::Cancelled);
        let closure = read_wait_fixture_closure(&fixture)?;
        assert_eq!(closure.after_revision(), record.revision());
        assert_eq!(
            closure.process(),
            forge_domain::NativeClosureProcess::ProcessGroupReaped
        );
        assert_eq!(closure.output_cursor(), output.next_cursor());
        assert!(output.events().iter().any(|event| {
            matches!(
                event,
                ExecutionOutputEvent::Chunk(chunk) if chunk.bytes() == expected_output
            )
        }));
        assert!(!runtime.journal_failed);
        stop_runtime(&mut runtime)?;
        fixture.finish()?;
    }
    Ok(())
}

#[test]
fn closed_native_owner_disabled_scope_preserves_execution_error() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let mut runtime = runtime_for(&fixture)?;
    let (identity, layout, request) =
        install_pending_start_fixture(&mut runtime, &fixture, ExecutionLaunchKind::Baseline)?;
    runtime.supervisor.client().start_execution_with_identity(
        identity,
        layout,
        request,
        ExecutionLaunchKind::Baseline,
        None,
        None,
    )?;
    runtime.progress_pending_start();
    assert!(runtime.pending_start.is_none());
    let _native_report = runtime.supervisor.shutdown()?;
    disable_wait_fixture_location(&fixture)?;

    let stop_result = runtime.stop_workspace_and_journal(fixture.workspace.scope.workspace_id());
    match stop_result {
        Err(ForgeExecutionCoordinatorError::CancellationAndJournal {
            cancellation,
            journal,
        }) => {
            assert!(matches!(*cancellation, ExecutionSupervisorError::Closed));
            assert!(matches!(
                *journal,
                ForgeExecutionCoordinatorError::JournalFailure(JournalFailure {
                    stage: JournalFailureStage::OutputRead,
                    ..
                })
            ));
        }
        other => return Err(format!("unexpected disabled-owner stop result: {other:?}").into()),
    }
    let (record, _output) = read_wait_fixture_store(&fixture)?;
    assert_eq!(record.state(), ExecutionState::Running);
    drop(runtime);
    fixture.finish()?;
    Ok(())
}

#[test]
fn unavailable_state_stop_cancels_real_child_without_synthesizing_terminal()
-> Result<(), Box<dyn Error>> {
    const SCRIPT: &str = "printf 'state-loss-ready\\n'; exec /bin/sleep 60";
    let fixture = WaitFixture::new_with_command("/bin/sh", &["-c", SCRIPT])?;
    let mut runtime = runtime_for(&fixture)?;
    let (identity, layout, request) = install_pending_start_command_fixture(
        &mut runtime,
        &fixture,
        ExecutionLaunchKind::Baseline,
        "/bin/sh",
        &["-c", SCRIPT],
    )?;
    runtime.supervisor.client().start_execution_with_identity(
        identity,
        layout,
        request,
        ExecutionLaunchKind::Baseline,
        None,
        None,
    )?;
    runtime.progress_pending_start();
    assert!(runtime.pending_start.is_none());

    let expected_output = b"state-loss-ready\n";
    let output_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        runtime.poll_and_journal();
        let (_record, output) = read_wait_fixture_store(&fixture)?;
        if output.events().iter().any(|event| {
            matches!(
                event,
                ExecutionOutputEvent::Chunk(chunk) if chunk.bytes() == expected_output
            )
        }) {
            break;
        }
        if runtime.journal_failed {
            return Err("pre-stop output journaling failed".into());
        }
        if Instant::now() >= output_deadline {
            return Err("state-loss child output did not become durable".into());
        }
        thread::yield_now();
    }

    disable_wait_fixture_location(&fixture)?;
    let mut moved_state = MovedStateDirectory::move_from(&fixture.workspace.workspace_root)?;
    let stop_result = runtime.stop_workspace_and_journal(fixture.workspace.scope.workspace_id());

    let event = wait_retained_terminal_event(&runtime, fixture.execution_id)?;
    assert!(matches!(
        event.result(),
        Ok(outcome)
            if outcome.status() == forge_domain::ExecutionCompletionStatus::Cancelled
    ));
    assert!(
        runtime
            .supervisor
            .client()
            .acknowledge_terminal_event(&event.key(), &event.identity())?
    );
    let _native_report = runtime.supervisor.shutdown()?;
    moved_state.restore()?;

    match stop_result {
        Err(ForgeExecutionCoordinatorError::JournalFailed) => {}
        other => {
            return Err(format!("unexpected unavailable-state stop result: {other:?}").into());
        }
    }
    let (record, output) = read_wait_fixture_store(&fixture)?;
    assert_eq!(record.state(), ExecutionState::Running);
    assert!(output.events().iter().any(|event| {
        matches!(
            event,
            ExecutionOutputEvent::Chunk(chunk) if chunk.bytes() == expected_output
        )
    }));
    drop(runtime);
    fixture.finish()?;
    Ok(())
}

fn wait_retained_terminal_event(
    runtime: &CoordinatorRuntime,
    execution_id: ExecutionId,
) -> Result<forge_execution::ExecutionSupervisorEvent, Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(event) = runtime
            .supervisor
            .client()
            .peek_terminal_events(MAX_TERMINAL_BACKLOG)?
            .into_iter()
            .find(|event| event.execution_id() == execution_id)
        {
            return Ok(event);
        }
        if Instant::now() >= deadline {
            return Err("cancelled terminal event was not retained by native owner".into());
        }
        thread::yield_now();
    }
}

#[test]
fn launch_failure_wait_preserves_timestamp_fence_and_ack_order() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let mut runtime = runtime_for(&fixture)?;
    runtime.launch_failure = Some(fixture_launch_failure(&fixture)?);
    let (blocked, receiver) = ForgeControlClient::journal_test_channel(0);
    runtime.control = blocked;
    assert!(!runtime.flush_launch_failure());
    assert!(!runtime.journal_failed);
    let start = start_request(
        ExecutionActionClass::DirectStructured,
        "test",
        "/usr/bin/true",
        "",
        ExecutionPermissions::new(false, false, false),
    )?;
    assert!(matches!(
        runtime.start_execution(start),
        Err(ForgeExecutionCoordinatorError::JournalFailed)
    ));
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    runtime.wait_for(
        |_, _| false,
        |pending| pending.belongs_to_workspace(WorkspaceId::from_uuid(id(0xDEAD))),
    )?;
    assert!(runtime.launch_failure.is_some());

    runtime.control = fixture.workspace.client.clone();
    let event = output_event(fixture.execution_id, b"retained")?;
    runtime.pending_output = Some(super::PendingOutput {
        ack_key: event.key(),
        events: vec![event],
        groups: Vec::new(),
        ack_state: super::OutputAckState::Readback,
    });
    assert!(!runtime.flush_launch_failure());
    let pending = runtime
        .launch_failure
        .as_ref()
        .ok_or("launch slot was dropped")?;
    assert_eq!(
        pending
            .resolved()
            .ok_or("launch command missing")?
            .command
            .observed_at(),
        timestamp(50)?
    );
    assert_eq!(
        fixture
            .workspace
            .client
            .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
            .ok_or("execution missing")?
            .state(),
        ExecutionState::Running
    );
    runtime.pending_output = None;
    runtime.wait_for(
        |_, _| false,
        |pending| pending.belongs_to_workspace(fixture.workspace.scope.workspace_id()),
    )?;
    assert!(runtime.launch_failure.is_none());
    let failed = fixture
        .workspace
        .client
        .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
        .ok_or("failed execution missing")?;
    assert_eq!(failed.state(), ExecutionState::Failed);
    assert_eq!(failed.timestamps().updated_at(), timestamp(50)?);
    assert_eq!(runtime.terminal_records, 1);
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn dropped_terminal_reply_reconciles_original_failure_timestamp() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let mut runtime = runtime_for(&fixture)?;
    runtime.launch_failure = Some(fixture_launch_failure(&fixture)?);
    let (control, requests) = ForgeControlClient::journal_test_channel(1);
    runtime.control = control;
    let owner = thread::spawn(move || -> Result<(), String> {
        let ForgeControlRequest::ExecutionJournalFail {
            authority,
            command,
            closure,
            response,
        } = requests.recv().map_err(|error| error.to_string())?
        else {
            return Err("expected failure write".into());
        };
        let _record = ForgeControl::execution_journal_fail(&authority, command, closure)
            .map_err(|error| error.to_string())?;
        drop(response);
        let ForgeControlRequest::ExecutionJournalReconcileTerminal {
            authority,
            before,
            command,
            closure,
            response,
        } = requests.recv().map_err(|error| error.to_string())?
        else {
            return Err("expected terminal readback".into());
        };
        response
            .send(ForgeControl::execution_journal_reconcile_terminal(
                &authority, &before, &command, closure,
            ))
            .map_err(|error| error.to_string())?;
        Ok(())
    });
    assert!(!runtime.flush_launch_failure());
    assert!(!runtime.journal_failed);
    assert_eq!(
        runtime
            .launch_failure
            .as_ref()
            .ok_or("launch slot missing")?
            .state,
        JournalWorkState::Readback
    );
    assert!(runtime.flush_launch_failure());
    assert!(!runtime.journal_failed);
    assert!(runtime.launch_failure.is_none());
    owner.join().map_err(|_| "terminal owner panicked")??;
    let failed = fixture
        .workspace
        .client
        .execution_get(fixture.workspace.scope.clone(), fixture.execution_id)?
        .ok_or("failed execution missing")?;
    assert_eq!(failed.state(), ExecutionState::Failed);
    assert_eq!(failed.timestamps().updated_at(), timestamp(50)?);
    assert_eq!(runtime.terminal_records, 1);
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn coordinator_wait_timeout_performs_final_authorized_read() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let mut runtime = runtime_for(&fixture)?;
    let deadline = Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .ok_or("timeout deadline underflow")?;
    let (request, completion) = wait_request(&fixture, deadline);
    runtime.waiters.push_back(pending_wait(
        request,
        ExecutionState::Running,
        fixture.running_revision,
    ));
    runtime.service_waiters(&JournalProgress::default());

    let result = completion.wait()?;
    assert!(result.timed_out());
    assert!(!result.changed());
    assert_eq!(result.state(), ExecutionState::Running);
    assert_eq!(result.revision(), fixture.running_revision);
    assert!(result.output().events().is_empty());
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn coordinator_wait_rejects_stale_authority_at_wake() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let mut runtime = runtime_for(&fixture)?;
    let deadline = Instant::now()
        .checked_add(std::time::Duration::from_secs(5))
        .ok_or("wait deadline overflow")?;
    let (request, completion) = wait_request(&fixture, deadline);
    runtime.handle_execution_wait(request);
    assert_eq!(runtime.waiters.len(), 1);

    let actor = fixture
        .workspace
        .client
        .activity_coordinator_actor(crate::CoordinatorActorRequest {
            scope: fixture.workspace.scope.clone(),
            activity_id: fixture.authority.activity_id,
            principal: AuthenticatedPrincipal::TrustedStdio,
        })?
        .ok_or("wait fixture coordinator actor missing")?;
    let _focus = fixture
        .workspace
        .client
        .agent_set_focus(AgentFocusRequest {
            scope: fixture.workspace.scope.clone(),
            activity_id: fixture.authority.activity_id,
            actor,
            agent_id: fixture.authority.agent_id,
            expected_revision: fixture.authority.expected_revision,
            focus: AgentFocus::new(
                Some(GoalAttribution::new(
                    fixture.authority.attribution.goal_id(),
                    fixture.authority.attribution.expected_goal_revision(),
                )),
                Some(fixture.authority.attribution.dag_revision()),
                None,
            )?,
            observed_at: timestamp(18)?,
        })?;
    let mut progress = JournalProgress::default();
    progress.record(fixture.execution_id);
    runtime.service_waiters(&progress);

    let response = completion.wait();
    assert!(matches!(
        response,
        Err(ForgeExecutionCoordinatorError::Control(_))
    ));
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn coordinator_wait_immediate_read_precedes_waiter_capacity_rejection() -> Result<(), Box<dyn Error>>
{
    let fixture = WaitFixture::new()?;
    let event = output_event(fixture.execution_id, b"already durable\n")?;
    fixture
        .workspace
        .client
        .execution_output_append_batch(fixture.workspace.scope.clone(), vec![event])?;
    let mut runtime = runtime_for(&fixture)?;
    for _ in 0..MAX_EXECUTION_WAITERS {
        let (request, completion) = wait_request(
            &fixture,
            Instant::now()
                .checked_add(std::time::Duration::from_secs(5))
                .ok_or("wait deadline overflow")?,
        );
        drop(completion);
        runtime.waiters.push_back(pending_wait(
            request,
            ExecutionState::Running,
            fixture.running_revision,
        ));
    }
    let (request, completion) = wait_request(
        &fixture,
        Instant::now()
            .checked_add(std::time::Duration::from_secs(5))
            .ok_or("wait deadline overflow")?,
    );
    runtime.handle_execution_wait(request);
    let result = completion.wait()?;
    assert!(result.changed());
    assert!(!result.timed_out());
    assert_eq!(runtime.waiters.len(), MAX_EXECUTION_WAITERS);
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn coordinator_wait_supports_multiple_waiters_for_one_execution() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let mut runtime = runtime_for(&fixture)?;
    let deadline = Instant::now()
        .checked_add(std::time::Duration::from_secs(5))
        .ok_or("wait deadline overflow")?;
    let (first_request, first_completion) = wait_request(&fixture, deadline);
    let (second_request, second_completion) = wait_request(&fixture, deadline);
    runtime.handle_execution_wait(first_request);
    runtime.handle_execution_wait(second_request);
    assert_eq!(runtime.waiters.len(), 2);

    let event = output_event(fixture.execution_id, b"fanout\n")?;
    fixture
        .workspace
        .client
        .execution_output_append_batch(fixture.workspace.scope.clone(), vec![event])?;
    let mut progress = JournalProgress::default();
    progress.record(fixture.execution_id);
    runtime.service_waiters(&progress);

    let first = first_completion.wait()?;
    let second = second_completion.wait()?;
    assert!(first.changed());
    assert!(second.changed());
    assert!(runtime.waiters.is_empty());
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn coordinator_shutdown_resolves_pending_waiters() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let mut runtime = runtime_for(&fixture)?;
    let deadline = Instant::now()
        .checked_add(std::time::Duration::from_secs(5))
        .ok_or("wait deadline overflow")?;
    let (request, completion) = wait_request(&fixture, deadline);
    runtime.handle_execution_wait(request);
    assert_eq!(runtime.waiters.len(), 1);
    runtime.resolve_waiters_as_closed();
    let response = completion.wait();
    assert!(matches!(
        response,
        Err(ForgeExecutionCoordinatorError::Closed)
    ));
    assert!(runtime.waiters.is_empty());
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn wait_observation_reports_output_and_terminal_progress() -> Result<(), Box<dyn Error>> {
    let id = ExecutionId::from_uuid(id(0xD001));
    let observation = ExecutionWaitObservation {
        output: ExecutionOutputRead::empty_for(id),
        state: ExecutionState::Running,
        revision: ExecutionRevision::INITIAL,
    };
    assert!(!observation.changed_without_baseline());
    assert!(!observation.changed_from(ExecutionState::Running, ExecutionRevision::INITIAL,));

    let terminal = ExecutionWaitObservation {
        output: ExecutionOutputRead::empty_for(id),
        state: ExecutionState::Completed,
        revision: ExecutionRevision::new(2)?,
    };
    assert!(terminal.changed_without_baseline());
    assert!(terminal.changed_from(ExecutionState::Running, ExecutionRevision::INITIAL,));
    let result = terminal.into_result(false, true);
    assert_eq!(result.state(), ExecutionState::Completed);
    assert_eq!(result.revision().get(), 2);
    assert!(result.changed());
    assert!(!result.timed_out());
    Ok(())
}

#[test]
fn journal_progress_is_bounded_by_unique_execution_ids() {
    let first = ExecutionId::from_uuid(id(0xD101));
    let second = ExecutionId::from_uuid(id(0xD102));
    let mut progress = JournalProgress::default();
    progress.record(first);
    progress.record(first);
    progress.record(second);
    assert!(progress.contains(first));
    assert!(progress.contains(second));
    assert_eq!(progress.execution_ids.len(), 2);
}

#[test]
fn wait_timeout_policy_is_explicitly_bounded() {
    assert_eq!(
        MAX_EXECUTION_WAIT_TIMEOUT,
        std::time::Duration::from_secs(30)
    );
    assert!(std::time::Duration::from_secs(30) <= MAX_EXECUTION_WAIT_TIMEOUT);
    assert!(std::time::Duration::from_secs(31) > MAX_EXECUTION_WAIT_TIMEOUT);
}

#[test]
fn wait_future_registers_waker_and_is_woken_by_completion() {
    let (mut handle, completion) = standalone_wait_handle();
    let wake_count = Arc::new(AtomicU64::new(0));
    let wake_handle = Waker::from(Arc::new(CountingWake {
        wakes: Arc::clone(&wake_count),
    }));
    let mut context = Context::from_waker(&wake_handle);
    assert!(matches!(
        Future::poll(Pin::new(&mut handle), &mut context),
        Poll::Pending
    ));
    completion.complete(Ok(sample_wait_result()));
    assert_eq!(wake_count.load(Ordering::Relaxed), 1);
    let result = Future::poll(Pin::new(&mut handle), &mut context);
    assert!(matches!(result, Poll::Ready(Ok(result)) if result.changed()));
}

#[test]
fn completion_does_not_propagate_a_panicking_waker() {
    let (mut handle, completion) = standalone_wait_handle();
    let panic_waker = Waker::from(Arc::new(PanicWake));
    let mut context = Context::from_waker(&panic_waker);
    assert!(matches!(
        Future::poll(Pin::new(&mut handle), &mut context),
        Poll::Pending
    ));
    completion.complete(Ok(sample_wait_result()));
    assert!(matches!(
        Future::poll(Pin::new(&mut handle), &mut context),
        Poll::Ready(Ok(_))
    ));
}

#[test]
fn begin_wait_returns_immediately_and_cancel_before_admission_is_safe() -> Result<(), Box<dyn Error>>
{
    let fixture = WaitFixture::new()?;
    let (sender, receiver) = mpsc::sync_channel(1);
    let (cancellation_sender, cancellation_receiver) =
        mpsc::sync_channel(EXECUTION_WAIT_CANCELLATION_CAPACITY);
    let accepting = Arc::new(AtomicBool::new(true));
    let client = ForgeExecutionCoordinatorClient {
        sender,
        cancellation_sender,
        accepting,
        verification_cancellation: Arc::new(AtomicBool::new(false)),
        next_waiter_id: Arc::new(AtomicU64::new(1)),
        rust_ci_available: false,
    };
    let started = Instant::now();
    let handle = begin_fixture_wait(&client, &fixture)?;
    assert!(started.elapsed() < Duration::from_secs(1));
    let waiter_id = handle.id();
    drop(handle);

    let request = receiver.try_recv().map_err(|_| "wait request missing")?;
    match request {
        CoordinatorRequest::WaitExecutionOutputAuthorizedAsync { request } => {
            assert_eq!(request.waiter_id, waiter_id);
            assert_eq!(
                request.state.load(Ordering::Acquire),
                EXECUTION_WAIT_CANCELLED
            );
        }
        CoordinatorRequest::WaitCancellationWake => {
            return Err("cancellation wake overtook wait request".into());
        }
        _ => return Err("unexpected coordinator request".into()),
    }
    assert_eq!(
        cancellation_receiver
            .try_recv()
            .map_err(|_| "cancellation missing")?,
        waiter_id
    );
    drop(client);
    fixture.finish()?;
    Ok(())
}

#[test]
fn cancellation_removes_only_its_retained_waiter() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, client) = runtime_and_client(&fixture)?;
    let first = begin_fixture_wait(&client, &fixture)?;
    let second = begin_fixture_wait(&client, &fixture)?;
    for _ in 0..2 {
        let request = match runtime.receive_request() {
            CoordinatorReceive::Request(request) => request,
            CoordinatorReceive::Timeout => return Err("unexpected wait timeout".into()),
            CoordinatorReceive::Closed => return Err("runtime closed unexpectedly".into()),
        };
        runtime.handle_request(request);
    }
    assert_eq!(runtime.waiters.len(), 2);
    let first_id = first.id();
    drop(first);
    runtime.drain_wait_cancellations();
    assert_eq!(runtime.waiters.len(), 1);
    assert_eq!(
        runtime.waiters.front().map(|waiter| waiter.waiter_id),
        Some(second.id())
    );
    assert_ne!(first_id, second.id());
    drop(second);
    runtime.drain_wait_cancellations();
    assert!(runtime.waiters.is_empty());
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn completion_and_cancellation_race_delivers_at_most_one_result() -> Result<(), Box<dyn Error>> {
    let bridge = Arc::new(ExecutionWaitCompletionBridge::new());
    let execution_id = ExecutionId::from_uuid(id(0xD201));
    let mut joins = Vec::new();
    for index in 0..8 {
        let bridge_for_thread = Arc::clone(&bridge);
        joins.push(thread::spawn(move || {
            if index % 2 == 0 {
                bridge_for_thread.complete(Ok(ExecutionWaitResult::new(
                    ExecutionOutputRead::empty_for(execution_id),
                    ExecutionState::Running,
                    ExecutionRevision::INITIAL,
                    false,
                    false,
                )));
            } else {
                let _cancelled = bridge_for_thread.cancel();
            }
        }));
    }
    for join in joins {
        join.join().map_err(|_| "wait race thread panicked")?;
    }
    let state = bridge.state.load(Ordering::Acquire);
    let result = bridge.wait();
    match state {
        EXECUTION_WAIT_CANCELLED => {
            assert!(matches!(
                result,
                Err(ForgeExecutionCoordinatorError::Closed)
            ));
        }
        EXECUTION_WAIT_COMPLETED => assert!(result.is_ok()),
        _ => return Err("wait race did not settle".into()),
    }
    Ok(())
}

#[test]
fn handle_drop_never_blocks_when_bounded_lanes_are_full() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, client) = runtime_and_client(&fixture)?;
    for value in 100..(100 + EXECUTION_WAIT_CANCELLATION_CAPACITY as u64) {
        let waiter_id = ExecutionWaiterId::new(value).ok_or("invalid test waiter id")?;
        client
            .cancellation_sender
            .try_send(waiter_id)
            .map_err(|_| "failed to fill cancellation lane")?;
    }
    let handle = begin_fixture_wait(&client, &fixture)?;
    for _ in 0..COORDINATOR_QUEUE_CAPACITY.saturating_sub(1) {
        client
            .sender
            .try_send(CoordinatorRequest::WaitCancellationWake)
            .map_err(|_| "failed to fill coordinator lane")?;
    }
    let started = Instant::now();
    drop(handle);
    assert!(started.elapsed() < Duration::from_secs(1));
    let request = match runtime.receive_request() {
        CoordinatorReceive::Request(CoordinatorRequest::WaitExecutionOutputAuthorizedAsync {
            request,
        }) => request,
        CoordinatorReceive::Request(_) => return Err("unexpected coordinator request".into()),
        CoordinatorReceive::Timeout => return Err("unexpected wait timeout".into()),
        CoordinatorReceive::Closed => return Err("runtime closed unexpectedly".into()),
    };
    assert_eq!(
        request.state.load(Ordering::Acquire),
        EXECUTION_WAIT_CANCELLED
    );
    runtime.handle_async_execution_wait(*request);
    assert!(runtime.waiters.is_empty());
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn shutdown_completes_non_cancelled_async_wait_as_closed() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let (mut runtime, client) = runtime_and_client(&fixture)?;
    let handle = begin_fixture_wait(&client, &fixture)?;
    let request = match runtime.receive_request() {
        CoordinatorReceive::Request(request) => request,
        CoordinatorReceive::Timeout => return Err("unexpected wait timeout".into()),
        CoordinatorReceive::Closed => return Err("runtime closed unexpectedly".into()),
    };
    runtime.handle_request(request);
    assert_eq!(runtime.waiters.len(), 1);
    runtime.resolve_waiters_as_closed();
    let result = handle.wait();
    assert!(matches!(
        result,
        Err(ForgeExecutionCoordinatorError::Closed)
    ));
    stop_runtime(&mut runtime)?;
    fixture.finish()?;
    Ok(())
}

#[test]
fn synchronous_wait_adapter_preserves_single_snapshot_result() -> Result<(), Box<dyn Error>> {
    let fixture = WaitFixture::new()?;
    let event = output_event(fixture.execution_id, b"sync adapter\n")?;
    fixture
        .workspace
        .client
        .execution_output_append_batch(fixture.workspace.scope.clone(), vec![event])?;
    let (runtime, client) = runtime_and_client(&fixture)?;
    let worker = thread::spawn(move || {
        let mut runtime = runtime;
        if let CoordinatorReceive::Request(request) = runtime.receive_request() {
            runtime.handle_request(request);
        }
        runtime.resolve_waiters_as_closed();
        let _ignored = runtime.supervisor.shutdown();
    });
    let result = client.execution_wait_authorized(
        fixture.authority.clone(),
        fixture.execution_id,
        forge_domain::ExecutionOutputCursor::initial(fixture.execution_id),
        8_192,
        8,
        Duration::from_secs(30),
    )?;
    assert!(result.changed());
    assert!(!result.timed_out());
    assert_eq!(result.output().events().len(), 1);
    worker.join().map_err(|_| "sync adapter worker panicked")?;
    fixture.finish()?;
    Ok(())
}
