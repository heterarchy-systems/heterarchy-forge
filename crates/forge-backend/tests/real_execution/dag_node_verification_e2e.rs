use super::*;
use forge_control::{
    AgentContextRequest, AgentExecutionAuthorityRequest, DagNodeUpdateRequest, FileActivityScope,
    SubmitExecutionForApproval,
};
use forge_domain::{
    DagEdge, DagNodeLifecycle, DagNodeVerificationDeclaration, WorkspaceRelativePath,
};

struct VerifiedDagFixture {
    fixture: Fixture,
    actor: ActivityCoordinatorActor,
    goal: RegisteredGoal,
    node_a: RegisteredDagNode,
    node_b: RegisteredDagNode,
    catalog_fingerprint: forge_domain::ProjectCommandCatalogFingerprint,
    provider_snapshot_a: Uuid,
    provider_snapshot_b: Uuid,
}

fn scope_payload(fixture: &Fixture) -> Value {
    json!({
        "workspace_id": fixture.scope.workspace_id().into_uuid(),
        "workspace_revision": fixture.scope.workspace_revision().get(),
        "locator": {
            "location_id": fixture.scope.locator().location_id().into_uuid(),
            "expected_revision": fixture.scope.locator().expected_revision().get(),
            "relative_root": fixture.scope.locator().relative_root().to_string_lossy(),
        },
    })
}

fn actor_payload(fixture: &Fixture) -> Value {
    json!({
        "workspace_id": fixture.scope.workspace_id().into_uuid(),
        "session_id": fixture.session_id.into_uuid(),
        "principal": {"kind": "trusted_stdio"},
    })
}

async fn post_command_with_request_id(
    address: SocketAddr,
    op: &str,
    request_id: Uuid,
    payload: Value,
) -> Result<(u16, Value), Box<dyn std::error::Error>> {
    let body = json!({
        "forge_api": 1,
        "request_id": request_id,
        "op": op,
        "payload": payload,
    })
    .to_string();
    let request = format!(
        "POST /api/v1/commands/{op} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {SECRET}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    exchange_json(address, &request).await
}

fn install_rust_ci_capability(fixture: &mut Fixture) -> Result<(), Box<dyn std::error::Error>> {
    let _old_approval = fixture.approval.shutdown()?;
    let _old_execution = fixture.execution.shutdown()?;
    let architecture = forge_execution::RustCiHostArchitecture::current()
        .ok_or("unsupported Rust CI test host")?;
    let host = fs::canonicalize(&fixture.root)?.join("rust-ci-host-home");
    let cargo = host.join(".cargo");
    let rustup = host.join(".rustup");
    fs::create_dir_all(cargo.join("bin"))?;
    fs::create_dir_all(cargo.join("registry"))?;
    fs::create_dir_all(rustup.join("toolchains").join(format!(
        "{}-{}-apple-darwin",
        forge_execution::RUST_CI_PINNED_VERSION,
        architecture.as_str()
    )))?;
    fs::write(cargo.join("bin/rustup"), b"rustup")?;
    fs::write(rustup.join("settings.toml"), b"version = 12\n")?;
    let input = forge_execution::RustCiDiscoveryInput::new(
        host,
        fixture.root.join("rust-ci-cache"),
        architecture,
        RuntimeInstanceId::from_uuid(Uuid::from_u128(0xC202)),
    )?;
    let capability = forge_execution::RustCiToolchainCapability::prepare(&input)?;
    fixture.execution = ForgeExecutionCoordinator::start_with_rust_ci_capability(
        fixture.client.clone(),
        2,
        Some(capability),
    )?;
    fixture.approval =
        ForgeApprovalCoordinator::start(fixture.client.clone(), fixture.execution.client())?;
    Ok(())
}

fn next_work_update_sequence(fixture: &Fixture) -> Result<i64, Box<dyn std::error::Error>> {
    let context = fixture
        .client
        .agent_get_context(AgentContextRequest {
            scope: fixture.scope.clone(),
            activity_id: fixture.activity_id,
            agent_id: fixture.agent_id,
            now: timestamp_now()?,
            focus_event_limit: AgentListLimit::DEFAULT,
            work_update_limit: AgentListLimit::DEFAULT,
        })?
        .ok_or("fixture Agent context is missing")?;
    context
        .work_updates()
        .iter()
        .map(|update| update.sequence().get())
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| "Agent work update sequence overflow".into())
}

fn focus_agent_on_node(
    fixture: &mut Fixture,
    actor: ActivityCoordinatorActor,
    goal: &RegisteredGoal,
    node: &RegisteredDagNode,
) -> Result<GoalNodeAttribution, Box<dyn std::error::Error>> {
    let agent_projection = fixture
        .client
        .agent_list(AgentListRequest {
            scope: fixture.scope.clone(),
            activity_id: Some(fixture.activity_id),
            now: timestamp_now()?,
            limit: AgentListLimit::DEFAULT,
        })?
        .into_iter()
        .find(|projection| projection.agent().id() == fixture.agent_id)
        .ok_or("Agent projection missing before focus")?;
    let observed_at = TimestampMillis::new(
        timestamp_now()?
            .get()
            .max(agent_projection.agent().updated_at().get())
            .checked_add(1)
            .ok_or("timestamp overflow")?,
    )?;
    let focus = AgentFocus::new(
        Some(GoalAttribution::new(goal.id(), goal.revision())),
        Some(node.dag_revision()),
        Some(AgentFocusNode::new(node.id(), node.revision())),
    )?;
    let focused = fixture.client.agent_set_focus(AgentFocusRequest {
        scope: fixture.scope.clone(),
        activity_id: fixture.activity_id,
        actor,
        agent_id: fixture.agent_id,
        expected_revision: agent_projection.agent().revision(),
        focus,
        observed_at,
    })?;
    fixture.agent_revision = focused.revision();
    Ok(GoalNodeAttribution::new(
        goal.id(),
        goal.revision(),
        node.dag_revision(),
        node.id(),
        node.revision(),
    ))
}

#[allow(clippy::too_many_lines)]
fn prepare_verified_dag_fixture() -> Result<VerifiedDagFixture, Box<dyn std::error::Error>> {
    let mut fixture = prepare_fixture()?;
    install_rust_ci_capability(&mut fixture)?;
    fs::create_dir_all(fixture.workspace_root.join("src"))?;
    fs::write(fixture.workspace_root.join("src/a.txt"), "CANONICAL_ONLY\n")?;
    fs::write(
        fixture.workspace_root.join("Makefile"),
        ".PHONY: ci\nci:\n\t@test -f src/a.txt && grep -q '^VERIFIED_A$$' src/a.txt\n\t@if [ -f src/b.txt ]; then grep -q '^VERIFIED_B$$' src/b.txt; fi\n\t@printf 'isolated candidate gate ok\\n'\n",
    )?;

    let activity = FileActivityScope {
        activity_id: fixture.activity_id,
        runtime_instance_id: fixture.runtime_instance_id,
        observed_at: timestamp_now()?,
    };
    let catalog =
        fixture
            .client
            .project_command_list(forge_control::ProjectCommandListRequest {
                scope: fixture.scope.clone(),
                activity,
            })?;
    let catalog_fingerprint = catalog.fingerprint();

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
        actor,
        goal,
        node_a: pending_a,
        node_b: pending_b,
        catalog_fingerprint,
        provider_snapshot_a: Uuid::now_v7(),
        provider_snapshot_b: Uuid::now_v7(),
    })
}

async fn run_isolated_gate(
    fixture: &Fixture,
    attribution: GoalNodeAttribution,
    catalog_fingerprint: forge_domain::ProjectCommandCatalogFingerprint,
) -> Result<ExecutionId, Box<dyn std::error::Error>> {
    let execution_id = ExecutionId::from_uuid(Uuid::now_v7());
    let project_command_id = forge_control::ProjectCommandId::new("make:ci".to_owned())?;
    let activity = FileActivityScope {
        activity_id: fixture.activity_id,
        runtime_instance_id: fixture.runtime_instance_id,
        observed_at: timestamp_now()?,
    };
    let list_request = forge_control::ProjectCommandListRequest {
        scope: fixture.scope.clone(),
        activity,
    };
    let resolved = fixture.client.project_command_execution_request_fenced(
        list_request,
        project_command_id.clone(),
        catalog_fingerprint,
        execution_id,
    )?;
    let project_evidence =
        forge_domain::ProjectCommandEvidence::new(resolved.class(), resolved.fingerprint());
    let authority = AgentExecutionAuthorityRequest {
        session_id: fixture.session_id,
        scope: fixture.scope.clone(),
        activity_id: fixture.activity_id,
        agent_id: fixture.agent_id,
        expected_revision: fixture.agent_revision,
        principal: AuthenticatedPrincipal::TrustedStdio,
        attribution,
        command_id: ExecutionCommandId::new(project_command_id.as_str().to_owned())?,
    };
    let approval = fixture.approval.client();
    let submitted = approval.submit_execution(
        SubmitExecutionForApproval::project_command(
            fixture.scope.clone(),
            fixture.activity_id,
            fixture.runtime_instance_id,
            resolved.request().clone(),
            project_evidence,
        )?
        .with_goal_node(attribution)
        .with_agent_authority(authority),
    )?;
    let started = approval.approve_once(submitted.approval_id())?;
    assert_eq!(started, execution_id);
    wait_for_terminal(fixture, execution_id).await?;
    Ok(execution_id)
}

async fn wait_for_terminal(
    fixture: &Fixture,
    execution_id: ExecutionId,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(record) = fixture
            .client
            .execution_get(fixture.scope.clone(), execution_id)?
            && record.state().is_terminal()
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("Forge execution did not reach a terminal state".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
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

#[allow(clippy::too_many_lines, clippy::similar_names)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_http_dag_stopped_verified_and_settled_enforces_isolated_gates_and_handoff()
-> Result<(), Box<dyn std::error::Error>> {
    let mut ctx = prepare_verified_dag_fixture()?;
    let state = assemble_fixture(
        backend_config()?,
        &ctx.fixture,
        &ctx.fixture.root.join("product-cache"),
        delegated_destination_id(&ctx.fixture)?,
    )?;
    let address = serve(state.clone()).await?;

    // Start Node A and focus Agent on Node A.
    let (start_a_status, start_a_body) =
        start_node_http(address, &ctx.fixture, &ctx.goal, &ctx.node_a).await?;
    assert_eq!(start_a_status, 200, "node.start(A): {start_a_body}");
    let dag_after_start_a = ctx
        .fixture
        .client
        .dag_get_revision(
            ctx.fixture.scope.clone(),
            ctx.goal.id(),
            DagRevisionNumber::INITIAL,
        )?
        .ok_or("DAG revision missing after node.start(A)")?;
    ctx.node_a = dag_after_start_a
        .nodes()
        .iter()
        .find(|node| node.id() == ctx.node_a.id())
        .cloned()
        .ok_or("active node A missing")?;
    let attr_a = focus_agent_on_node(&mut ctx.fixture, ctx.actor, &ctx.goal, &ctx.node_a)?;
    let ws_a = ctx
        .fixture
        .client
        .dag_node_workspace(
            ctx.fixture.scope.clone(),
            ctx.goal.id(),
            ctx.node_a.dag_revision(),
            ctx.node_a.id(),
        )?
        .ok_or("node A worktree missing")?;

    // 1. Running the gate BEFORE node.seal_candidate must fail closed (never falls back to canonical).
    let unsealed_attempt = run_isolated_gate(&ctx.fixture, attr_a, ctx.catalog_fingerprint).await;
    assert!(
        unsealed_attempt.is_err(),
        "gate before candidate seal must abort at admission rather than running against canonical workspace"
    );

    // 2. Failure mode 1: Gate failure on A's sealed candidate keeps B waiting.
    fs::write(ws_a.worktree_path().join("src/a.txt"), "BROKEN_A\n")?;
    let seal_fail_req = Uuid::now_v7();
    let (seal_status, seal_body) = seal_candidate_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        seal_fail_req,
        Some(ctx.provider_snapshot_a),
        timestamp_now()?,
    )
    .await?;
    assert_eq!(seal_status, 200, "node.seal_candidate(broken): {seal_body}");
    assert_eq!(seal_body["result"]["write_scope_confined"], true);

    // While A is Stopped (unverified), B must wait and receipt_refs/get must report Pending.
    assert_node_b_still_blocked(address, &ctx.fixture, &ctx.goal, &ctx.node_b).await?;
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
        json!(seal_fail_req)
    );
    let (pending_receipt_status, pending_receipt) = receipt_get_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        ctx.node_a.revision().get(),
        seal_fail_req,
        None,
        Some(ctx.provider_snapshot_a),
    )
    .await?;
    assert_eq!(
        pending_receipt_status, 200,
        "pending receipt: {pending_receipt}"
    );
    assert_eq!(pending_receipt["result"]["receipt"]["state"], "pending");
    assert_eq!(
        pending_receipt["result"]["node_acceptance"]["kind"],
        "pending"
    );

    let failed_gate_exec = stage(
        run_isolated_gate(&ctx.fixture, attr_a, ctx.catalog_fingerprint).await,
        "step2_failed_gate_exec",
    )?;
    let (fail_complete_status, fail_complete_body) = complete_node_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        Uuid::now_v7(),
        Some(failed_gate_exec),
        Some(ctx.provider_snapshot_a),
        timestamp_now()?,
    )
    .await?;
    assert_ne!(
        fail_complete_status, 200,
        "failing gate must reject node.complete: {fail_complete_body}"
    );
    let (rej_status, rej_receipt) = receipt_get_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        ctx.node_a.revision().get(),
        seal_fail_req,
        Some(failed_gate_exec),
        Some(ctx.provider_snapshot_a),
    )
    .await?;
    assert_eq!(rej_status, 200, "rejected receipt readback: {rej_receipt}");
    assert_eq!(rej_receipt["result"]["node_acceptance"]["kind"], "rejected");
    assert_eq!(
        rej_receipt["result"]["node_acceptance"]["reason"],
        "gate_verification_failed"
    );
    assert_node_b_still_blocked(address, &ctx.fixture, &ctx.goal, &ctx.node_b).await?;

    // 3. Failure mode 2: Out-of-scope file write keeps B waiting even when gate passes.
    fs::write(ws_a.worktree_path().join("src/a.txt"), "VERIFIED_A\n")?;
    fs::write(ws_a.worktree_path().join("src/outside.txt"), "ILLEGAL\n")?;
    let seal_oos_req = Uuid::now_v7();
    let (oos_seal_status, oos_seal_body) = seal_candidate_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        seal_oos_req,
        Some(ctx.provider_snapshot_a),
        timestamp_now()?,
    )
    .await?;
    assert_eq!(oos_seal_status, 200, "seal out-of-scope: {oos_seal_body}");
    assert_eq!(oos_seal_body["result"]["write_scope_confined"], false);
    assert_eq!(oos_seal_body["result"]["violation_path"], "src/outside.txt");
    let oos_gate_exec = run_isolated_gate(&ctx.fixture, attr_a, ctx.catalog_fingerprint).await?;
    let (oos_complete_status, oos_complete_body) = complete_node_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        Uuid::now_v7(),
        Some(oos_gate_exec),
        Some(ctx.provider_snapshot_a),
        timestamp_now()?,
    )
    .await?;
    assert_ne!(
        oos_complete_status, 200,
        "out-of-scope write must reject node.complete even with exit-0 gate: {oos_complete_body}"
    );
    let (oos_receipt_status, oos_receipt) = receipt_get_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        ctx.node_a.revision().get(),
        seal_oos_req,
        Some(oos_gate_exec),
        Some(ctx.provider_snapshot_a),
    )
    .await?;
    assert_eq!(oos_receipt_status, 200, "oos receipt: {oos_receipt}");
    assert_eq!(oos_receipt["result"]["node_acceptance"]["kind"], "rejected");
    assert_eq!(
        oos_receipt["result"]["node_acceptance"]["reason"],
        "write_scope_violation"
    );
    assert_eq!(
        oos_receipt["result"]["node_acceptance"]["violation_path"],
        "src/outside.txt"
    );
    assert_node_b_still_blocked(address, &ctx.fixture, &ctx.goal, &ctx.node_b).await?;

    // 4. Failure mode 3: Tampered candidate.manifest (manifest mismatch) keeps B waiting.
    fs::remove_file(ws_a.worktree_path().join("src/outside.txt"))?;
    let seal_tamper_req = Uuid::now_v7();
    let (tamper_seal_status, _) = seal_candidate_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        seal_tamper_req,
        Some(ctx.provider_snapshot_a),
        timestamp_now()?,
    )
    .await?;
    assert_eq!(tamper_seal_status, 200);
    let tamper_gate_exec = run_isolated_gate(&ctx.fixture, attr_a, ctx.catalog_fingerprint).await?;
    let candidate_manifest_path = ctx
        .fixture
        .workspace_root
        .join(".heterarchy-forge/artifacts/node-workspaces")
        .join(ctx.goal.id().into_uuid().to_string())
        .join(ctx.node_a.dag_revision().get().to_string())
        .join(ctx.node_a.id().into_uuid().to_string())
        .join("candidate.manifest");
    let original_manifest = fs::read_to_string(&candidate_manifest_path)?;
    fs::write(&candidate_manifest_path, "corrupted=true\n")?;
    let tampered_gate_attempt =
        run_isolated_gate(&ctx.fixture, attr_a, ctx.catalog_fingerprint).await;
    assert!(
        tampered_gate_attempt.is_err(),
        "gate execution must abort when candidate.manifest is corrupted"
    );
    let (tamper_complete_status, tamper_complete_body) = complete_node_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        Uuid::now_v7(),
        Some(tamper_gate_exec),
        Some(ctx.provider_snapshot_a),
        timestamp_now()?,
    )
    .await?;
    assert_ne!(
        tamper_complete_status, 200,
        "manifest mismatch must reject node.complete: {tamper_complete_body}"
    );
    assert_node_b_still_blocked(address, &ctx.fixture, &ctx.goal, &ctx.node_b).await?;
    fs::write(&candidate_manifest_path, original_manifest)?;

    // 5. Failure mode 4: Bypass via dag_node_update setting declared A to Completed must fail closed.
    let forged_completed = RegisteredDagNode::from_parts(
        ctx.node_a.goal_id(),
        ctx.node_a.dag_revision(),
        ctx.node_a.definition().clone(),
        DagNodeLifecycle::Completed,
        ctx.node_a.created_at(),
        add_millis(timestamp_now()?, 5)?,
        forge_domain::DagNodeRevision::new(ctx.node_a.revision().get() + 1)?,
    )?;
    let bypass_result = ctx.fixture.client.dag_node_update(DagNodeUpdateRequest {
        scope: ctx.fixture.scope.clone(),
        expected_revision: ctx.node_a.revision(),
        node: forged_completed,
    });
    assert!(
        bypass_result.is_err(),
        "dag_node_update must not bypass verification for declared nodes"
    );
    assert_node_b_still_blocked(address, &ctx.fixture, &ctx.goal, &ctx.node_b).await?;

    // 6. Failure mode 5: Re-sealing invalidates prior gate execution (prevents stale/canonical substitution).
    let seal_a_valid_req = Uuid::now_v7();
    let seal_a_valid_at = timestamp_now()?;
    let (valid_seal_status, valid_seal_body) = seal_candidate_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        seal_a_valid_req,
        Some(ctx.provider_snapshot_a),
        seal_a_valid_at,
    )
    .await?;
    assert_eq!(valid_seal_status, 200, "seal valid A: {valid_seal_body}");
    let (stale_gate_status, stale_gate_body) = complete_node_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        Uuid::now_v7(),
        Some(tamper_gate_exec),
        Some(ctx.provider_snapshot_a),
        timestamp_now()?,
    )
    .await?;
    assert_ne!(
        stale_gate_status, 200,
        "execution bound to prior candidate must be rejected: {stale_gate_body}"
    );
    assert_node_b_still_blocked(address, &ctx.fixture, &ctx.goal, &ctx.node_b).await?;

    // 7. Success path for A: run isolated gate on latest sealed candidate, then node.complete(A).
    let pass_gate_a = run_isolated_gate(&ctx.fixture, attr_a, ctx.catalog_fingerprint).await?;
    let complete_a_req = Uuid::now_v7();
    let complete_a_at = timestamp_now()?;
    let (complete_a_status, complete_a_body) = complete_node_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        complete_a_req,
        Some(pass_gate_a),
        Some(ctx.provider_snapshot_a),
        complete_a_at,
    )
    .await?;
    assert_eq!(
        complete_a_status, 200,
        "node.complete(A): {complete_a_body}"
    );
    assert_eq!(complete_a_body["result"]["state"], "Completed");

    let (verified_a_status, verified_a_receipt) = receipt_get_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        ctx.node_a.revision().get(),
        complete_a_req,
        Some(pass_gate_a),
        Some(ctx.provider_snapshot_a),
    )
    .await?;
    assert_eq!(
        verified_a_status, 200,
        "verified A receipt: {verified_a_receipt}"
    );
    assert_eq!(verified_a_receipt["result"]["receipt"]["state"], "sealed");
    assert_eq!(
        verified_a_receipt["result"]["node_acceptance"]["kind"],
        "verified"
    );
    assert_eq!(
        verified_a_receipt["result"]["node_acceptance"]["execution_id"],
        json!(pass_gate_a.into_uuid())
    );
    assert_eq!(
        verified_a_receipt["result"]["node_acceptance"]["declared_write_paths"],
        json!(["src/a.txt"])
    );
    assert_eq!(
        verified_a_receipt["result"]["goal_settlement"]["kind"],
        "absent"
    );
    // Canonical workspace must STILL be untouched!
    assert_eq!(
        fs::read_to_string(ctx.fixture.workspace_root.join("src/a.txt"))?,
        "CANONICAL_ONLY\n"
    );

    // 8. Now Node B unlocks! Start B, verify A's output was handed off into B's isolated worktree.
    let (start_b_status, start_b_body) =
        start_node_http(address, &ctx.fixture, &ctx.goal, &ctx.node_b).await?;
    assert_eq!(
        start_b_status, 200,
        "node.start(B) after A Verified: {start_b_body}"
    );
    let dag_after_start_b = ctx
        .fixture
        .client
        .dag_get_revision(
            ctx.fixture.scope.clone(),
            ctx.goal.id(),
            DagRevisionNumber::INITIAL,
        )?
        .ok_or("DAG revision missing after node.start(B)")?;
    ctx.node_b = dag_after_start_b
        .nodes()
        .iter()
        .find(|node| node.id() == ctx.node_b.id())
        .cloned()
        .ok_or("active node B missing")?;
    let attr_b = focus_agent_on_node(&mut ctx.fixture, ctx.actor, &ctx.goal, &ctx.node_b)?;
    let ws_b = ctx
        .fixture
        .client
        .dag_node_workspace(
            ctx.fixture.scope.clone(),
            ctx.goal.id(),
            ctx.node_b.dag_revision(),
            ctx.node_b.id(),
        )?
        .ok_or("node B worktree missing after handoff")?;
    assert_eq!(
        fs::read_to_string(ws_b.worktree_path().join("src/a.txt"))?,
        "VERIFIED_A\n",
        "B's worktree must contain A's verified handoff"
    );

    // Complete and verify Node B.
    fs::write(ws_b.worktree_path().join("src/b.txt"), "VERIFIED_B\n")?;
    let seal_b_req = Uuid::now_v7();
    let (seal_b_status, seal_b_body) = seal_candidate_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_b,
        seal_b_req,
        Some(ctx.provider_snapshot_b),
        timestamp_now()?,
    )
    .await?;
    assert_eq!(seal_b_status, 200, "seal B: {seal_b_body}");
    let pass_gate_b = run_isolated_gate(&ctx.fixture, attr_b, ctx.catalog_fingerprint).await?;
    let complete_b_req = Uuid::now_v7();
    let (complete_b_status, complete_b_body) = complete_node_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_b,
        complete_b_req,
        Some(pass_gate_b),
        Some(ctx.provider_snapshot_b),
        timestamp_now()?,
    )
    .await?;
    assert_eq!(
        complete_b_status, 200,
        "node.complete(B): {complete_b_body}"
    );

    // 9. Both A and B are Verified, yet DAG is NOT Settled before dag.settle!
    let (pre_settle_b_status, pre_settle_b) = receipt_get_http(
        address,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_b,
        ctx.node_b.revision().get(),
        complete_b_req,
        Some(pass_gate_b),
        Some(ctx.provider_snapshot_b),
    )
    .await?;
    assert_eq!(pre_settle_b_status, 200);
    assert_eq!(
        pre_settle_b["result"]["node_acceptance"]["kind"],
        "verified"
    );
    assert_eq!(pre_settle_b["result"]["goal_settlement"]["kind"], "absent");
    assert_eq!(
        fs::read_to_string(ctx.fixture.workspace_root.join("src/a.txt"))?,
        "CANONICAL_ONLY\n"
    );
    assert!(!ctx.fixture.workspace_root.join("src/b.txt").exists());

    // 10. Settle DAG into canonical workspace.
    let settlement_id = Uuid::now_v7();
    let settle_at = timestamp_now()?;
    let (settle_status, settle_body) =
        settle_dag_http(address, &ctx.fixture, &ctx.goal, settlement_id, settle_at).await?;
    assert_eq!(settle_status, 200, "dag.settle: {settle_body}");
    assert_eq!(
        fs::read_to_string(ctx.fixture.workspace_root.join("src/a.txt"))?,
        "VERIFIED_A\n"
    );
    assert_eq!(
        fs::read_to_string(ctx.fixture.workspace_root.join("src/b.txt"))?,
        "VERIFIED_B\n"
    );

    // 11. Restart HTTP server and verify readback + exact request replay idempotency.
    let shutdown = state.shutdown(Duration::from_secs(5)).await;
    assert!(shutdown.is_successful(), "first backend shutdown failed");
    let state2 = assemble_fixture(
        backend_config()?,
        &ctx.fixture,
        &ctx.fixture.root.join("product-cache"),
        delegated_destination_id(&ctx.fixture)?,
    )?;
    let address2 = serve(state2.clone()).await?;

    let (post_settle_a_status, post_settle_a) = receipt_get_http(
        address2,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        ctx.node_a.revision().get(),
        complete_a_req,
        Some(pass_gate_a),
        Some(ctx.provider_snapshot_a),
    )
    .await?;
    assert_eq!(post_settle_a_status, 200, "post-restart A: {post_settle_a}");
    assert_eq!(
        post_settle_a["result"]["node_acceptance"]["kind"],
        "verified"
    );
    assert_eq!(post_settle_a["result"]["goal_settlement"]["kind"], "found");
    assert_eq!(
        post_settle_a["result"]["goal_settlement"]["state"],
        "applied"
    );

    // Exact replay after restart must be idempotent without duplicate handoff.
    let (replay_seal_status, replay_seal) = seal_candidate_http(
        address2,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        seal_a_valid_req,
        Some(ctx.provider_snapshot_a),
        seal_a_valid_at,
    )
    .await?;
    assert_eq!(
        replay_seal_status, 200,
        "exact node.seal_candidate replay must succeed: {replay_seal}"
    );
    let (replay_complete_status, replay_complete) = complete_node_http(
        address2,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        complete_a_req,
        Some(pass_gate_a),
        Some(ctx.provider_snapshot_a),
        complete_a_at,
    )
    .await?;
    assert_eq!(
        replay_complete_status, 200,
        "exact node.complete replay must succeed: {replay_complete}"
    );
    let (replay_settle_status, replay_settle) =
        settle_dag_http(address2, &ctx.fixture, &ctx.goal, settlement_id, settle_at).await?;
    assert_eq!(
        replay_settle_status, 200,
        "exact dag.settle replay must succeed: {replay_settle}"
    );
    let (mismatch_replay_status, _) = complete_node_http(
        address2,
        &ctx.fixture,
        &ctx.goal,
        &ctx.node_a,
        complete_a_req,
        Some(pass_gate_a),
        Some(Uuid::now_v7()),
        complete_a_at,
    )
    .await?;
    assert_ne!(
        mismatch_replay_status, 200,
        "altered replay must fail closed"
    );

    let shutdown2 = state2.shutdown(Duration::from_secs(5)).await;
    assert!(shutdown2.is_successful(), "second backend shutdown failed");
    let snapshot_cleanup = restore_fixture_verification_directories(
        &ctx.fixture
            .workspace_root
            .join(".heterarchy-forge/artifacts/verification"),
        0,
    );
    let fixture_shutdown = ctx.fixture.shutdown();
    snapshot_cleanup?;
    fixture_shutdown?;
    Ok(())
}
