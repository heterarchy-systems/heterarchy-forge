//! Fixture steps shared by the pure-backend suites.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use forge_control::{
    AgentBindingActivateRequest, AgentBindingReserveRequest, AgentDagPlanCommitRequest,
    CoordinatorClaimRequest, DagNodeStartRequest, ForgeControl, ForgeControlClient,
    ResolvedWorkspaceScope,
};
use forge_domain::{
    ActivityCoordinatorActor, ActivityId, AgentDagDraft, AgentDagPlanRequest,
    AgentDagPlanRequestId, AgentDeclaredRole, AgentDisplayName, AgentInstanceId, AgentSessionId,
    AgentTransportKind, AgentWorkUpdateId, AgentWorkUpdateSequence, AuthenticatedPrincipal,
    DagAcceptanceCriterion, DagNodeDefinition, DagNodeId, DagNodeObjective, DagNodeOrdinal,
    DagNodeTitle, DagRevision, DagRevisionId, DagRevisionNumber, GoalAttribution, GoalContract,
    GoalId, GoalObjective, GoalStatement, LocationId, RegisteredDagNode, RegisteredGoal,
    TimestampMillis, WorkspaceId, WorkspaceRoot,
};
use forge_persistence::{
    AgentBindingActivationRequest, AgentBindingReservationRequest, AgentOperationsFreezeRequest,
    GlobalRegistry, WorkspaceStore,
};
use forge_workspace::{LocationService, WorkspaceStateLayout};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

pub(crate) const SECRET: &str = "pure-backend-secret";
pub(crate) const HTTP_ROUNDTRIP_TIMEOUT: Duration = Duration::from_secs(30);

/// Identities of the one native Agent a suite drives inside a Workspace.
pub(crate) struct AgentSeed<'a> {
    pub(crate) scope: &'a ResolvedWorkspaceScope,
    pub(crate) workspace_root: &'a Path,
    pub(crate) activity_id: ActivityId,
    pub(crate) session_id: AgentSessionId,
    pub(crate) agent_id: AgentInstanceId,
    pub(crate) name: &'a str,
}

pub(crate) fn timestamp_now() -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    Ok(TimestampMillis::new(i64::try_from(millis)?)?)
}

pub(crate) fn add_millis(
    timestamp: TimestampMillis,
    millis: i64,
) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    Ok(TimestampMillis::new(
        timestamp
            .get()
            .checked_add(millis)
            .ok_or("timestamp overflow")?,
    )?)
}

pub(crate) fn stage<T, E>(
    result: Result<T, E>,
    label: &str,
) -> Result<T, Box<dyn std::error::Error>>
where
    E: Into<Box<dyn std::error::Error>>,
{
    result.map_err(|error| {
        let error = error.into();
        let mut details = format!("{label}: {error}");
        let mut source = error.source();
        for _ in 0..8 {
            let Some(cause) = source else {
                break;
            };
            let _ = std::fmt::Write::write_fmt(&mut details, format_args!("; caused_by={cause}"));
            source = cause.source();
        }
        details.into()
    })
}

/// Register one Location and establish one Workspace in the shared registry.
pub(crate) fn prepare_workspace(
    root: &Path,
    name: &str,
    registry_path: &Path,
    now: TimestampMillis,
) -> Result<(ResolvedWorkspaceScope, PathBuf), Box<dyn std::error::Error>> {
    let location_root = root.join(format!("location-{name}"));
    let workspace_dir_name = format!("workspace-{name}");
    let workspace_root = location_root.join(&workspace_dir_name);
    fs::create_dir_all(&workspace_root)?;
    let location_id = LocationId::from_uuid(Uuid::now_v7());
    let workspace_id = WorkspaceId::from_uuid(Uuid::now_v7());
    let mut locations =
        LocationService::new(stage(GlobalRegistry::open(registry_path), "open registry")?);
    let location = stage(
        locations.register_selected_path(location_id, name, &location_root, now),
        "register location",
    )?;
    let layout = stage(
        WorkspaceStateLayout::initialize(&workspace_root),
        "initialize workspace",
    )?;
    let establish = forge_domain::EstablishWorkspace::new(
        workspace_id,
        location.id(),
        WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
        layout.root_fingerprint()?,
        add_millis(now, 1)?,
    );
    drop(WorkspaceStore::open(&layout, &establish)?);
    drop(locations);
    let control = ForgeControl::for_test(GlobalRegistry::open(registry_path)?);
    let located = control
        .workspace_discover(location_id, forge_domain::LocationRevision::INITIAL)?
        .into_iter()
        .find(|entry| entry.display_name() == workspace_dir_name)
        .ok_or("workspace discovery entry missing")?
        .locator()
        .clone();
    let scope = stage(
        control.resolve_workspace(
            location_id,
            forge_domain::LocationRevision::INITIAL,
            &located,
        ),
        "resolve workspace",
    )?;
    Ok((scope, workspace_root))
}

/// Freeze Agent operations, then reserve, delegate and activate the binding.
pub(crate) fn bind_native_agent(
    client: &ForgeControlClient,
    seed: &AgentSeed<'_>,
    now: TimestampMillis,
) -> Result<(), Box<dyn std::error::Error>> {
    let layout = WorkspaceStateLayout::inspect_existing(seed.workspace_root)?
        .ok_or("workspace layout missing")?;
    let mut store = WorkspaceStore::open_existing(&layout)?;
    let freeze = stage(
        store.freeze_agent_operations(&AgentOperationsFreezeRequest::new(
            Uuid::now_v7(),
            Uuid::now_v7(),
            add_millis(now, 20)?,
        )?),
        "freeze agent operations",
    )?;
    drop(store);
    let request_id = Uuid::now_v7();
    let reservation = stage(
        AgentBindingReservationRequest::new(
            request_id,
            seed.activity_id,
            seed.agent_id,
            seed.session_id,
            AuthenticatedPrincipal::TrustedStdio,
            add_millis(now, 21)?,
        ),
        "reservation request",
    )?;
    let _ = stage(
        client.reserve_agent_binding(AgentBindingReserveRequest {
            scope: seed.scope.clone(),
            freeze: freeze.clone(),
            reservation,
            observed_at: add_millis(now, 22)?,
        }),
        "reserve binding",
    )?;
    let delegation = stage(
        client.delegate_agent_operations(forge_control::AgentOperationsDelegationRequest {
            scope: seed.scope.clone(),
            freeze,
            manifest_digest: [0xA1; 32],
            observed_at: add_millis(now, 23)?,
        }),
        "delegate operations",
    )?;
    let activation = stage(
        AgentBindingActivationRequest::new(
            request_id,
            [0xA2; 32],
            AgentDisplayName::new(format!("{}-agent", seed.name))?,
            AgentDeclaredRole::new("executor".to_owned())?,
            AgentTransportKind::Stdio,
        ),
        "activation request",
    )?;
    let _ = stage(
        client.activate_agent_binding(AgentBindingActivateRequest {
            scope: seed.scope.clone(),
            delegation,
            activation,
            session_id: seed.session_id,
            principal: AuthenticatedPrincipal::TrustedStdio,
            observed_at: add_millis(now, 24)?,
        }),
        "activate binding",
    )?;
    Ok(())
}

/// Claim the Coordinator, then plan and start one Goal/DAG node.
pub(crate) fn plan_workspace_work(
    client: &ForgeControlClient,
    seed: &AgentSeed<'_>,
    now: TimestampMillis,
) -> Result<ActivityCoordinatorActor, Box<dyn std::error::Error>> {
    let binding = stage(
        client.activity_coordinator_claim(CoordinatorClaimRequest {
            session_id: seed.session_id,
            scope: seed.scope.clone(),
            activity_id: seed.activity_id,
            agent_id: seed.agent_id,
            principal: AuthenticatedPrincipal::TrustedStdio,
            observed_at: add_millis(now, 30)?,
        }),
        "claim coordinator",
    )?;
    let actor = ActivityCoordinatorActor::new(
        seed.scope.workspace_id(),
        seed.activity_id,
        binding.agent_id(),
        binding.revision(),
        AuthenticatedPrincipal::TrustedStdio,
        seed.session_id,
    );
    let goal = RegisteredGoal::create(
        GoalId::from_uuid(Uuid::now_v7()),
        seed.scope.workspace_id(),
        seed.activity_id,
        GoalContract::new(
            GoalObjective::new("Pure backend proof".to_owned())?,
            vec![GoalStatement::new("Durable effects read back".to_owned())?],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?,
        add_millis(now, 31)?,
    );
    let _ = stage(
        client.goal_create(seed.scope.clone(), actor, goal.clone()),
        "goal_create",
    )?;
    let definition = DagNodeDefinition::new(
        DagNodeId::from_uuid(Uuid::now_v7()),
        DagNodeOrdinal::new(0)?,
        DagNodeTitle::new("Pure backend work".to_owned())?,
        DagNodeObjective::new("Exercise the HTTP surface".to_owned())?,
        vec![DagAcceptanceCriterion::new(
            "Effects are durable".to_owned(),
        )?],
    )?;
    let revision = DagRevision::new(
        DagRevisionId::from_uuid(Uuid::now_v7()),
        goal.id(),
        goal.revision(),
        DagRevisionNumber::INITIAL,
        None,
        vec![definition.clone()],
        Vec::new(),
        add_millis(now, 32)?,
    )?;
    let pending = RegisteredDagNode::create(
        goal.id(),
        DagRevisionNumber::INITIAL,
        definition,
        add_millis(now, 32)?,
    );
    let plan = AgentDagPlanRequest::new(
        AgentDagPlanRequestId::from_uuid(Uuid::now_v7()),
        actor,
        GoalAttribution::new(goal.id(), goal.revision()),
        None,
        None,
        AgentDagDraft::new(revision, vec![pending.clone()], Vec::new())?,
        AgentWorkUpdateId::from_uuid(Uuid::now_v7()),
        AgentWorkUpdateSequence::INITIAL,
        add_millis(now, 33)?,
    );
    let _ = stage(
        client.agent_dag_plan_commit(AgentDagPlanCommitRequest {
            scope: seed.scope.clone(),
            request: plan,
        }),
        "dag plan commit",
    )?;
    let _ = stage(
        client.dag_node_start(DagNodeStartRequest {
            scope: seed.scope.clone(),
            activity_id: seed.activity_id,
            session_id: seed.session_id,
            principal: AuthenticatedPrincipal::TrustedStdio,
            goal_id: goal.id(),
            expected_goal_revision: goal.revision(),
            expected_dag_revision: DagRevisionNumber::INITIAL,
            node_id: pending.id(),
            expected_revision: pending.revision(),
            observed_at: add_millis(now, 34)?,
        }),
        "dag node start",
    )?;
    Ok(actor)
}

pub(crate) fn scope_json(scope: &ResolvedWorkspaceScope) -> Value {
    json!({
        "workspace_id": scope.workspace_id().into_uuid(),
        "workspace_revision": scope.workspace_revision().get(),
        "locator": {
            "location_id": scope.locator().location_id().into_uuid(),
            "expected_revision": scope.locator().expected_revision().get(),
            "relative_root": scope.locator().relative_root().to_string_lossy(),
        }
    })
}

pub(crate) async fn post_json(
    address: SocketAddr,
    op: &str,
    payload: Value,
) -> Result<(u16, Value), Box<dyn std::error::Error>> {
    let body = json!({
        "forge_api": 1,
        "request_id": Uuid::now_v7(),
        "op": op,
        "payload": payload,
    })
    .to_string();
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    let request = format!(
        "POST /api/v1/commands/{op} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {SECRET}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    tokio::time::timeout(HTTP_ROUNDTRIP_TIMEOUT, stream.read_to_end(&mut response))
        .await
        .map_err(|_| "HTTP command round-trip exceeded its bound")??;
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    Ok((status, serde_json::from_str(&body)?))
}
