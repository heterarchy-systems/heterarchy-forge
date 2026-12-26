use std::fs;
use std::path::PathBuf;

use forge_control::{
    AgentExecutionAuthorityRequest, ApprovalSubmissionStatus, ControlErrorCode,
    ForgeApprovalCoordinator, ForgeControl, ForgeControlWorker, ForgeExecutionCoordinator,
    SemanticEventsPageRequest, SubmitExecutionForApproval, WorkspaceSemanticSnapshotRequest,
};
use forge_domain::{
    ActivityId, AgentInstanceId, AgentInstanceRevision, AgentSessionId, AuthenticatedPrincipal,
    DagNodeId, DagNodeRevision, DagRevisionNumber, EstablishWorkspace, ExecutionAttribution,
    ExecutionCommandId, ExecutionId, ExecutionKind, ExecutionLimits, ExecutionListLimit,
    ExecutionOutputLimit, ExecutionPermissions, ExecutionProgram, ExecutionRequest,
    ExecutionTimeoutMillis, FileContentHash, GoalId, GoalNodeAttribution, GoalRevision, LocationId,
    LocationRevision, ProjectCommandCatalogFingerprint, ProjectCommandClass,
    ProjectCommandEvidence, RuntimeInstanceId, TimestampMillis, WorkspaceId, WorkspaceRevision,
    WorkspaceRoot,
};
use forge_persistence::{GlobalRegistry, WorkspaceStore};
use forge_workspace::{LocationService, WorkspaceStateLayout};
use uuid::Uuid;

struct TempRoot(PathBuf);

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    scope: forge_control::ResolvedWorkspaceScope,
    activity_id: ActivityId,
    runtime_instance_id: RuntimeInstanceId,
    control_client: forge_control::ForgeControlClient,
    control_worker: ForgeControlWorker,
    _root: TempRoot,
}

fn timestamp(value: i64) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    Ok(TimestampMillis::new(value)?)
}

fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!(
        "heterarchy-forge-approval-participation-{}-{}",
        std::process::id(),
        Uuid::now_v7()
    ));
    fs::create_dir_all(&root)?;
    let location_root = root.join("location");
    let workspace_root = location_root.join("workspace");
    let registry_path = root.join("registry.sqlite3");
    fs::create_dir_all(&workspace_root)?;

    let location_id = LocationId::from_uuid(Uuid::from_u128(0xA101));
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(0xA102));
    let mut locations = LocationService::new(GlobalRegistry::open(&registry_path)?);
    let location = locations.register_selected_path(
        location_id,
        "Approval participation fixture",
        &location_root,
        timestamp(1)?,
    )?;
    let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
    let establish = EstablishWorkspace::new(
        workspace_id,
        location.id(),
        WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
        layout.root_fingerprint()?,
        timestamp(2)?,
    );
    drop(WorkspaceStore::open(&layout, &establish)?);
    drop(locations);

    let control = ForgeControl::for_test(GlobalRegistry::open(&registry_path)?);
    let locator = control
        .workspace_discover(location_id, LocationRevision::INITIAL)?
        .into_iter()
        .find(|entry| entry.display_name() == "workspace")
        .ok_or("initialized Workspace was not discovered")?
        .locator()
        .clone();
    let scope = control.resolve_workspace(location_id, LocationRevision::INITIAL, &locator)?;
    let (control_client, control_worker) = ForgeControlWorker::start(control)?;
    let activity_id = ActivityId::from_uuid(Uuid::from_u128(0xA103));
    let runtime_instance_id = RuntimeInstanceId::from_uuid(Uuid::from_u128(0xA104));
    let _activity = control_client
        .bootstrap_activity(
            scope.clone(),
            activity_id,
            runtime_instance_id,
            timestamp(3)?,
            timestamp(86_400_003)?,
        )
        .map_err(|error| format!("bootstrap_activity: {error:?}"))?;

    Ok(Fixture {
        _root: TempRoot(root),
        scope,
        activity_id,
        runtime_instance_id,
        control_client,
        control_worker,
    })
}

fn pending_execution_request(
    execution_id: ExecutionId,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
) -> Result<ExecutionRequest, Box<dyn std::error::Error>> {
    Ok(ExecutionRequest::new(
        ExecutionAttribution::new(execution_id, workspace_id, activity_id),
        ExecutionKind::Structured {
            program: ExecutionProgram::new(PathBuf::from("/usr/bin/true"))?,
            arguments: Vec::new(),
        },
        None,
        ExecutionLimits::new(
            ExecutionTimeoutMillis::new(30_000)?,
            ExecutionOutputLimit::DEFAULT,
        ),
        ExecutionPermissions::new(false, false, false),
    )?)
}

fn authority(
    fixture: &Fixture,
) -> Result<AgentExecutionAuthorityRequest, Box<dyn std::error::Error>> {
    Ok(AgentExecutionAuthorityRequest {
        session_id: AgentSessionId::from_uuid(Uuid::from_u128(0xA108)),
        scope: fixture.scope.clone(),
        activity_id: fixture.activity_id,
        agent_id: AgentInstanceId::from_uuid(Uuid::from_u128(0xA109)),
        expected_revision: AgentInstanceRevision::INITIAL,
        principal: AuthenticatedPrincipal::TrustedStdio,
        attribution: GoalNodeAttribution::new(
            GoalId::from_uuid(Uuid::from_u128(0xA10A)),
            GoalRevision::INITIAL,
            DagRevisionNumber::INITIAL,
            DagNodeId::from_uuid(Uuid::from_u128(0xA10B)),
            DagNodeRevision::INITIAL,
        ),
        command_id: ExecutionCommandId::new("make:ci".to_owned())?,
    })
}

#[test]
fn shutdown_is_scoped_to_the_coordinator_that_admitted_the_work()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let execution_id = ExecutionId::from_uuid(Uuid::from_u128(0xA105));
    let approval_id = forge_domain::ApprovalRequestId::from_uuid(Uuid::from_u128(0xA106));

    let mut execution_a = ForgeExecutionCoordinator::start(fixture.control_client.clone(), 1)?;
    let execution_client_a = execution_a.client();
    let mut approval_a =
        ForgeApprovalCoordinator::start(fixture.control_client.clone(), execution_client_a)?;
    let approval_client_a = approval_a.client();

    let mut execution_b = ForgeExecutionCoordinator::start(fixture.control_client.clone(), 1)?;
    let execution_client_b = execution_b.client();
    let mut approval_b =
        ForgeApprovalCoordinator::start(fixture.control_client.clone(), execution_client_b)?;
    let approval_client_b = approval_b.client();

    let submitted = approval_client_a
        .submit_execution(
            SubmitExecutionForApproval::project_command(
                fixture.scope.clone(),
                fixture.activity_id,
                fixture.runtime_instance_id,
                pending_execution_request(
                    execution_id,
                    fixture.scope.workspace_id(),
                    fixture.activity_id,
                )?,
                ProjectCommandEvidence::new(
                    ProjectCommandClass::Verify,
                    ProjectCommandCatalogFingerprint::from_hash(FileContentHash::from_bytes(
                        [0xA8; FileContentHash::BYTE_LEN],
                    )),
                ),
                authority(&fixture)?,
            )?
            .with_approval_id(approval_id),
        )
        .map_err(|error| format!("submit_execution: {error:?}"))?;
    assert_eq!(submitted.status(), ApprovalSubmissionStatus::Pending);
    assert_eq!(submitted.approval_id(), approval_id);

    let pending_before = approval_client_a.list_pending(fixture.scope.clone())?;
    assert_eq!(pending_before.len(), 1);
    assert_eq!(pending_before[0].approval_id(), approval_id);
    assert!(pending_before[0].actionable());

    let observed_by_b = approval_client_b.list_pending(fixture.scope.clone())?;
    assert_eq!(observed_by_b.len(), 1);
    assert_eq!(observed_by_b[0].approval_id(), approval_id);
    assert!(!observed_by_b[0].actionable());

    let b_stop = approval_b.shutdown()?;
    assert_eq!(b_stop.pending_cancelled(), 0);
    assert_eq!(b_stop.executions_cancelled(), 0);
    assert_eq!(
        approval_client_a.list_pending(fixture.scope.clone())?,
        pending_before
    );

    let a_stop = approval_a.shutdown()?;
    assert_eq!(a_stop.pending_cancelled(), 1);
    assert_eq!(a_stop.executions_cancelled(), 0);
    assert!(
        fixture
            .control_client
            .list_pending_approvals(fixture.scope.clone(), ExecutionListLimit::new(8)?)?
            .is_empty()
    );

    let _ = execution_a.shutdown()?;
    let _ = execution_b.shutdown()?;
    fixture.control_worker.shutdown()?;
    Ok(())
}

#[test]
fn semantic_projections_require_exact_requested_workspace_scope()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture()?;
    let correct_page = fixture
        .control_client
        .semantic_events_page(SemanticEventsPageRequest {
            scope: fixture.scope.clone(),
            after: 0,
            limit: 64,
        })?;
    assert_eq!(correct_page.scope(), &fixture.scope);
    let correct_snapshot =
        fixture
            .control_client
            .workspace_semantic_snapshot(WorkspaceSemanticSnapshotRequest {
                scope: fixture.scope.clone(),
            })?;
    assert_eq!(correct_snapshot.scope(), &fixture.scope);

    let wrong_workspace = forge_control::ResolvedWorkspaceScope::from_observation(
        WorkspaceId::from_uuid(Uuid::from_u128(0xB101)),
        fixture.scope.workspace_revision(),
        fixture.scope.locator().clone(),
    );
    let wrong_page = fixture
        .control_client
        .semantic_events_page(SemanticEventsPageRequest {
            scope: wrong_workspace.clone(),
            after: 0,
            limit: 64,
        });
    assert_eq!(
        wrong_page.err().map(|error| error.code()),
        Some(ControlErrorCode::WorkspaceRevisionConflict)
    );
    let wrong_snapshot =
        fixture
            .control_client
            .workspace_semantic_snapshot(WorkspaceSemanticSnapshotRequest {
                scope: wrong_workspace,
            });
    assert_eq!(
        wrong_snapshot.err().map(|error| error.code()),
        Some(ControlErrorCode::WorkspaceRevisionConflict)
    );

    let stale_scope = forge_control::ResolvedWorkspaceScope::from_observation(
        fixture.scope.workspace_id(),
        WorkspaceRevision::new(fixture.scope.workspace_revision().get() + 1)?,
        fixture.scope.locator().clone(),
    );
    let stale_page = fixture
        .control_client
        .semantic_events_page(SemanticEventsPageRequest {
            scope: stale_scope.clone(),
            after: 0,
            limit: 64,
        });
    assert_eq!(
        stale_page.err().map(|error| error.code()),
        Some(ControlErrorCode::WorkspaceRevisionConflict)
    );
    let stale_snapshot = fixture
        .control_client
        .workspace_semantic_snapshot(WorkspaceSemanticSnapshotRequest { scope: stale_scope });
    assert_eq!(
        stale_snapshot.err().map(|error| error.code()),
        Some(ControlErrorCode::WorkspaceRevisionConflict)
    );
    fixture.control_worker.shutdown()?;
    Ok(())
}
