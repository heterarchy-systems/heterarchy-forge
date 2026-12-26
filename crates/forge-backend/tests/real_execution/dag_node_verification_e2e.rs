use super::*;
use forge_control::DagNodeUpdateRequest;
use forge_domain::{
    DagEdge, DagNodeLifecycle, DagNodeVerificationDeclaration, WorkspaceRelativePath,
};

struct VerifiedDagFixture {
    fixture: Fixture,
    goal: RegisteredGoal,
    node_a: RegisteredDagNode,
    node_b: RegisteredDagNode,
    provider_snapshot_a: Uuid,
}

fn actor_payload(fixture: &Fixture) -> Value {
    json!({
        "workspace_id": fixture.scope.workspace_id().into_uuid(),
        "session_id": fixture.session_id.into_uuid(),
        "principal": {"kind": "trusted_stdio"},
    })
}

#[allow(clippy::too_many_lines)]
fn prepare_verified_dag_fixture() -> Result<VerifiedDagFixture, Box<dyn std::error::Error>> {
    let fixture = prepare_fixture()?;
    fs::create_dir_all(fixture.workspace_root.join("src"))?;
    fs::write(fixture.workspace_root.join("src/a.txt"), "CANONICAL_ONLY\n")?;
    fs::write(
        fixture.workspace_root.join("Makefile"),
        "ci:
	@true
",
    )?;
    let catalog_fingerprint = forge_domain::ProjectCommandCatalogFingerprint::from_hash(
        forge_domain::FileContentHash::from_bytes([7; 32]),
    );

    let actor = fixture
        .client
        .activity_coordinator_actor(forge_control::CoordinatorActorRequest {
            scope: fixture.scope.clone(),
            activity_id: fixture.activity_id,
            principal: AuthenticatedPrincipal::TrustedStdio,
        })?
        .ok_or("coordinator actor missing")?;
    let now = timestamp_now()?;
    let goal = RegisteredGoal::create(
        GoalId::from_uuid(Uuid::now_v7()),
        fixture.scope.workspace_id(),
        fixture.activity_id,
        GoalContract::new(
            GoalObjective::new("Verify A->B isolated candidate gating and settlement".to_owned())?,
            vec![GoalStatement::new(
                "Node B waits until Node A is Verified; DAG settles only via dag.settle".to_owned(),
            )?],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?,
        now,
    );
    let _created = fixture
        .client
        .goal_create(fixture.scope.clone(), actor, goal.clone())?;

    let command_id = ExecutionCommandId::new("make:ci".to_owned())?;
    let decl_a = DagNodeVerificationDeclaration::new(
        vec![WorkspaceRelativePath::new(PathBuf::from("Makefile"))?],
        vec![WorkspaceRelativePath::new(PathBuf::from("src/a.txt"))?],
        command_id.clone(),
        catalog_fingerprint,
    )?;
    let decl_b = DagNodeVerificationDeclaration::new(
        vec![
            WorkspaceRelativePath::new(PathBuf::from("Makefile"))?,
            WorkspaceRelativePath::new(PathBuf::from("src/a.txt"))?,
        ],
        vec![WorkspaceRelativePath::new(PathBuf::from("src/b.txt"))?],
        command_id,
        catalog_fingerprint,
    )?;

    let def_a = DagNodeDefinition::new(
        DagNodeId::from_uuid(Uuid::now_v7()),
        DagNodeOrdinal::new(0)?,
        DagNodeTitle::new("Node A".to_owned())?,
        DagNodeObjective::new("Write verified src/a.txt".to_owned())?,
        vec![DagAcceptanceCriterion::new(
            "src/a.txt passes isolated gate".to_owned(),
        )?],
    )?
    .with_verification(decl_a);
    let def_b = DagNodeDefinition::new(
        DagNodeId::from_uuid(Uuid::now_v7()),
        DagNodeOrdinal::new(1)?,
        DagNodeTitle::new("Node B".to_owned())?,
        DagNodeObjective::new("Write verified src/b.txt using Node A handoff".to_owned())?,
        vec![DagAcceptanceCriterion::new(
            "src/b.txt passes isolated gate".to_owned(),
        )?],
    )?
    .with_verification(decl_b);

    let dag_time = add_millis(now, 10)?;
    let revision = DagRevision::new(
        DagRevisionId::from_uuid(Uuid::now_v7()),
        goal.id(),
        goal.revision(),
        DagRevisionNumber::INITIAL,
        None,
        vec![def_a.clone(), def_b.clone()],
        vec![DagEdge::new(def_a.id(), def_b.id())],
        dag_time,
    )?;
    let pending_a =
        RegisteredDagNode::create(goal.id(), DagRevisionNumber::INITIAL, def_a, dag_time);
    let pending_b =
        RegisteredDagNode::create(goal.id(), DagRevisionNumber::INITIAL, def_b, dag_time);
    let plan = AgentDagPlanRequest::new(
        AgentDagPlanRequestId::from_uuid(Uuid::now_v7()),
        actor,
        GoalAttribution::new(goal.id(), goal.revision()),
        None,
        None,
        AgentDagDraft::new(
            revision,
            vec![pending_a.clone(), pending_b.clone()],
            Vec::new(),
        )?,
        AgentWorkUpdateId::from_uuid(Uuid::now_v7()),
        AgentWorkUpdateSequence::new(next_work_update_sequence(&fixture)?)?,
        add_millis(dag_time, 1)?,
    );
    let _committed = fixture
        .client
        .agent_dag_plan_commit(AgentDagPlanCommitRequest {
            scope: fixture.scope.clone(),
            request: plan,
        })?;

    Ok(VerifiedDagFixture {
        fixture,
        goal,
        node_a: pending_a,
        node_b: pending_b,
        provider_snapshot_a: Uuid::now_v7(),
    })
}

async fn start_node_http(
    address: SocketAddr,
    fixture: &Fixture,
    goal: &RegisteredGoal,
    node: &RegisteredDagNode,
) -> Result<(u16, Value), Box<dyn std::error::Error>> {
    post_command(
        address,
        "node.start",
        json!({
            "scope": scope_payload(fixture),
            "activity_id": fixture.activity_id.into_uuid(),
            "actor": actor_payload(fixture),
            "goal_id": goal.id().into_uuid(),
            "expected_goal_revision": goal.revision().get(),
            "expected_dag_revision": node.dag_revision().get(),
            "node_id": node.id().into_uuid(),
            "expected_node_revision": node.revision().get(),
            "observed_at_ms": timestamp_now()?.get(),
        }),
    )
    .await
}

async fn seal_candidate_http(
    address: SocketAddr,
    fixture: &Fixture,
    goal: &RegisteredGoal,
    node: &RegisteredDagNode,
    request_id: Uuid,
    provider_snapshot_id: Option<Uuid>,
    observed_at: TimestampMillis,
) -> Result<(u16, Value), Box<dyn std::error::Error>> {
    post_command_with_request_id(
        address,
        "node.seal_candidate",
        request_id,
        json!({
            "scope": scope_payload(fixture),
            "activity_id": fixture.activity_id.into_uuid(),
            "actor": actor_payload(fixture),
            "goal_id": goal.id().into_uuid(),
            "expected_goal_revision": goal.revision().get(),
            "expected_dag_revision": node.dag_revision().get(),
            "node_id": node.id().into_uuid(),
            "expected_node_revision": node.revision().get(),
            "provider_snapshot_id": provider_snapshot_id.map(|id| id.to_string()),
            "observed_at_ms": observed_at.get(),
        }),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn complete_node_http(
    address: SocketAddr,
    fixture: &Fixture,
    goal: &RegisteredGoal,
    node: &RegisteredDagNode,
    request_id: Uuid,
    execution_id: Option<ExecutionId>,
    provider_snapshot_id: Option<Uuid>,
    observed_at: TimestampMillis,
) -> Result<(u16, Value), Box<dyn std::error::Error>> {
    post_command_with_request_id(
        address,
        "node.complete",
        request_id,
        json!({
            "scope": scope_payload(fixture),
            "activity_id": fixture.activity_id.into_uuid(),
            "actor": actor_payload(fixture),
            "goal_id": goal.id().into_uuid(),
            "expected_goal_revision": goal.revision().get(),
            "expected_dag_revision": node.dag_revision().get(),
            "node_id": node.id().into_uuid(),
            "expected_node_revision": node.revision().get(),
            "execution_id": execution_id.map(ExecutionId::into_uuid),
            "provider_snapshot_id": provider_snapshot_id.map(|id| id.to_string()),
            "observed_at_ms": observed_at.get(),
        }),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn receipt_get_http(
    address: SocketAddr,
    fixture: &Fixture,
    goal: &RegisteredGoal,
    node: &RegisteredDagNode,
    expected_node_revision: i64,
    completion_request_id: Uuid,
    execution_id: Option<ExecutionId>,
    provider_snapshot_id: Option<Uuid>,
) -> Result<(u16, Value), Box<dyn std::error::Error>> {
    post_command(
        address,
        "dag.node_receipt.get",
        json!({
            "schema_version": 1,
            "scope": scope_payload(fixture),
            "activity_id": fixture.activity_id.into_uuid(),
            "goal_id": goal.id().into_uuid(),
            "expected_goal_created_at_ms": goal.timestamps().created_at().get(),
            "expected_goal_revision": goal.revision().get(),
            "dag_revision": node.dag_revision().get(),
            "node_id": node.id().into_uuid(),
            "expected_node_revision": expected_node_revision,
            "completion_request_id": completion_request_id.to_string(),
            "execution_id": execution_id.map(ExecutionId::into_uuid),
            "provider_snapshot_id": provider_snapshot_id.map(|id| id.to_string()),
        }),
    )
    .await
}

async fn receipt_refs_http(
    address: SocketAddr,
    fixture: &Fixture,
    goal: &RegisteredGoal,
) -> Result<(u16, Value), Box<dyn std::error::Error>> {
    post_command(
        address,
        "dag.node_receipt_refs.list_current",
        json!({
            "schema_version": 1,
            "scope": scope_payload(fixture),
            "activity_id": fixture.activity_id.into_uuid(),
            "goal_id": goal.id().into_uuid(),
            "expected_goal_created_at_ms": goal.timestamps().created_at().get(),
            "expected_goal_revision": goal.revision().get(),
            "expected_dag_revision": DagRevisionNumber::INITIAL.get(),
        }),
    )
    .await
}

async fn settle_dag_http(
    address: SocketAddr,
    fixture: &Fixture,
    goal: &RegisteredGoal,
    settlement_id: Uuid,
    observed_at: TimestampMillis,
) -> Result<(u16, Value), Box<dyn std::error::Error>> {
    post_command(
        address,
        "dag.settle",
        json!({
            "scope": scope_payload(fixture),
            "activity_id": fixture.activity_id.into_uuid(),
            "actor": actor_payload(fixture),
            "goal_id": goal.id().into_uuid(),
            "expected_goal_revision": goal.revision().get(),
            "expected_dag_revision": DagRevisionNumber::INITIAL.get(),
            "settlement_id": settlement_id,
            "observed_at_ms": observed_at.get(),
        }),
    )
    .await
}

async fn assert_node_b_still_blocked(
    address: SocketAddr,
    fixture: &Fixture,
    goal: &RegisteredGoal,
    node_b: &RegisteredDagNode,
) -> Result<(), Box<dyn std::error::Error>> {
    let (start_b_status, start_b_body) = start_node_http(address, fixture, goal, node_b).await?;
    assert_ne!(
        start_b_status, 200,
        "downstream node B must remain blocked before upstream A is Verified: {start_b_body}"
    );
    let b_workspace = fixture.client.dag_node_workspace(
        fixture.scope.clone(),
        goal.id(),
        node_b.dag_revision(),
        node_b.id(),
    )?;
    assert!(
        b_workspace.is_none(),
        "downstream node B worktree must not be provisioned before A is Verified"
    );
    Ok(())
}

/// No gate can run, so a node that declares verification stays unverified:
/// every route to completion is refused and nothing reaches its successor or
/// the canonical Workspace.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_http_declared_node_without_a_gate_never_completes_or_settles()
-> Result<(), Box<dyn std::error::Error>> {
    let mut ctx = prepare_verified_dag_fixture()?;
    let state = assemble_fixture(
        backend_config()?,
        &ctx.fixture,
        delegated_destination_id(&ctx.fixture)?,
    )?;
    let address = serve(state.clone()).await?;

    let (start_status, start_body) =
        start_node_http(address, &ctx.fixture, &ctx.goal, &ctx.node_a).await?;
    assert_eq!(start_status, 200, "node.start(A): {start_body}");
    let started = ctx
        .fixture
        .client
        .dag_get_revision(
            ctx.fixture.scope.clone(),
            ctx.goal.id(),
            DagRevisionNumber::INITIAL,
        )?
        .ok_or("DAG revision missing after node.start(A)")?;
    ctx.node_a = started
        .nodes()
        .iter()
        .find(|node| node.id() == ctx.node_a.id())
        .cloned()
        .ok_or("active node A missing")?;
    let worktree = ctx
        .fixture
        .client
        .dag_node_workspace(
            ctx.fixture.scope.clone(),
            ctx.goal.id(),
            ctx.node_a.dag_revision(),
            ctx.node_a.id(),
        )?
        .ok_or("node A worktree missing")?;

    // An out-of-scope write is reported by the seal itself.
    fs::write(worktree.worktree_path().join("src/a.txt"), "VERIFIED_A\n")?;
    let outside = worktree.worktree_path().join("src/outside.txt");
    fs::write(&outside, "ILLEGAL\n")?;
    let (oos_status, oos_body) = seal_candidate_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        Uuid::now_v7(),
        Some(ctx.provider_snapshot_a),
        timestamp_now()?,
    )
    .await?;
    assert_eq!(oos_status, 200, "seal out-of-scope: {oos_body}");
    assert_eq!(oos_body["result"]["write_scope_confined"], false);
    assert_eq!(oos_body["result"]["violation_path"], "src/outside.txt");
    fs::remove_file(outside)?;

    let seal_request = Uuid::now_v7();
    let seal_at = timestamp_now()?;
    for label in ["seal", "exact replay"] {
        let (status, body) = seal_candidate_http(
            address,
            &ctx.fixture,
            &ctx.goal,
            &ctx.node_a,
            seal_request,
            Some(ctx.provider_snapshot_a),
            seal_at,
        )
        .await?;
        assert_eq!(status, 200, "{label}: {body}");
        assert_eq!(body["result"]["write_scope_confined"], true);
    }

    let (refs_status, refs_body) = receipt_refs_http(address, &ctx.fixture, &ctx.goal).await?;
    assert_eq!(refs_status, 200, "receipt refs pending: {refs_body}");
    let node_a_ref = refs_body["result"]["nodes"]
        .as_array()
        .and_then(|nodes| {
            nodes
                .iter()
                .find(|entry| entry["node_id"] == json!(ctx.node_a.id().into_uuid()))
        })
        .ok_or("node A receipt ref missing")?;
    assert_eq!(node_a_ref["receipt_ref"]["kind"], "known");
    assert_eq!(node_a_ref["receipt_ref"]["state"], "pending");
    assert_eq!(
        node_a_ref["receipt_ref"]["completion_request_id"],
        json!(seal_request)
    );
    let (receipt_status, receipt) = receipt_get_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        ctx.node_a.revision().get(),
        seal_request,
        None,
        Some(ctx.provider_snapshot_a),
    )
    .await?;
    assert_eq!(receipt_status, 200, "pending receipt: {receipt}");
    assert_eq!(receipt["result"]["receipt"]["state"], "pending");
    assert_eq!(receipt["result"]["node_acceptance"]["kind"], "pending");

    // Neither an absent nor an unknown execution may complete the node.
    for execution_id in [None, Some(ExecutionId::from_uuid(Uuid::now_v7()))] {
        let (status, body) = complete_node_http(
            address,
            &ctx.fixture,
            &ctx.goal,
            &ctx.node_a,
            Uuid::now_v7(),
            execution_id,
            Some(ctx.provider_snapshot_a),
            timestamp_now()?,
        )
        .await?;
        assert_ne!(status, 200, "unverified node.complete: {body}");
    }
    let forged_completed = RegisteredDagNode::from_parts(
        ctx.node_a.goal_id(),
        ctx.node_a.dag_revision(),
        ctx.node_a.definition().clone(),
        DagNodeLifecycle::Completed,
        ctx.node_a.created_at(),
        add_millis(timestamp_now()?, 5)?,
        forge_domain::DagNodeRevision::new(ctx.node_a.revision().get() + 1)?,
    )?;
    assert!(
        ctx.fixture
            .client
            .dag_node_update(DagNodeUpdateRequest {
                scope: ctx.fixture.scope.clone(),
                expected_revision: ctx.node_a.revision(),
                node: forged_completed,
            })
            .is_err(),
        "dag_node_update must not bypass verification for declared nodes"
    );
    assert_node_b_still_blocked(address, &ctx.fixture, &ctx.goal, &ctx.node_b).await?;

    let (settle_status, settle_body) = settle_dag_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        Uuid::now_v7(),
        timestamp_now()?,
    )
    .await?;
    assert_ne!(settle_status, 200, "unverified dag.settle: {settle_body}");
    assert_eq!(
        fs::read_to_string(ctx.fixture.workspace_root.join("src/a.txt"))?,
        "CANONICAL_ONLY\n"
    );

    let shutdown = state.shutdown(Duration::from_secs(5)).await;
    assert!(shutdown.is_successful(), "backend shutdown failed");
    ctx.fixture.shutdown()?;
    Ok(())
}
