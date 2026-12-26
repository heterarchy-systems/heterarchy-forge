use super::*;
use forge_control::{
    AgentContextRequest, AgentExecutionAuthorityRequest, FileActivityScope,
    SubmitExecutionForApproval,
};
use sha2::{Digest, Sha256};
use std::time::Instant;

const STDOUT: &str = "node receipt execution\n";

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
        "POST /api/v1/commands/{op} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        super::SECRET,
        body.len()
    );
    super::exchange_json(address, &request).await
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

fn install_test_rust_ci_capability(
    fixture: &mut Fixture,
) -> Result<(), Box<dyn std::error::Error>> {
    let _old_approval_report = fixture.approval.shutdown()?;
    let _old_execution_report = fixture.execution.shutdown()?;
    let architecture = forge_execution::RustCiHostArchitecture::current()
        .ok_or("unsupported Rust CI test host")?;
    let host = fs::canonicalize(&fixture.root)?.join("rust-ci-host-home");
    let cargo = host.join(".cargo");
    let rustup = host.join(".rustup");
    fs::create_dir_all(cargo.join("bin"))?;
    fs::create_dir_all(cargo.join("registry"))?;
    fs::create_dir_all(
        rustup
            .join("toolchains")
            .join(architecture.pinned_toolchain_name()),
    )?;
    fs::write(cargo.join("bin/rustup"), b"rustup")?;
    fs::write(rustup.join("settings.toml"), b"version = 12\n")?;
    let input = forge_execution::RustCiDiscoveryInput::new(
        host,
        fixture.root.join("rust-ci-cache"),
        architecture,
        RuntimeInstanceId::from_uuid(Uuid::from_u128(0xC101)),
    )?;
    let capability = forge_execution::RustCiToolchainCapability::prepare(&input)?;
    fixture.execution = ForgeExecutionCoordinator::start_with_rust_ci_capability(
        fixture.client.clone(),
        2,
        forge_control::RustCiRuntimeMode::enabled(capability),
    )?;
    fixture.approval =
        ForgeApprovalCoordinator::start(fixture.client.clone(), fixture.execution.client())?;
    Ok(())
}

fn approved_execution(fixture: &Fixture) -> Result<ExecutionId, Box<dyn std::error::Error>> {
    fs::write(
        fixture.workspace_root.join("Makefile"),
        ".PHONY: ci\nci:\n\t@printf 'node receipt execution\\n'\n\t@false\n",
    )?;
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
    let catalog = fixture.client.project_command_list(list_request.clone())?;
    let request_digest = catalog.request_digest(&project_command_id)?;
    assert_ne!(request_digest.as_bytes(), &[0; 32]);
    let resolved = fixture.client.project_command_execution_request_fenced(
        list_request,
        project_command_id.clone(),
        catalog.fingerprint(),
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
        attribution: fixture.attribution,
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
            authority,
        )?
        .with_goal_node(fixture.attribution),
    )?;
    assert_eq!(
        submitted.status(),
        forge_control::ApprovalSubmissionStatus::Pending
    );
    let started = approval.approve_once(submitted.approval_id())?;
    assert_eq!(started, execution_id);
    Ok(execution_id)
}

async fn wait_for_terminal(
    fixture: &Fixture,
    execution_id: ExecutionId,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let record = fixture
            .client
            .execution_get(fixture.scope.clone(), execution_id)?
            .ok_or("durable execution record is missing")?;
        if record.state().is_terminal() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("Forge execution did not reach a terminal state".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn receipt_get_payload(
    fixture: &Fixture,
    completion_request_id: Uuid,
    execution_id: Option<ExecutionId>,
    provider_snapshot_id: Option<Uuid>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let goal = fixture
        .client
        .goal_get(
            fixture.scope.clone(),
            fixture.activity_id,
            fixture.attribution.goal_id(),
        )?
        .ok_or("receipt Goal is missing")?;
    Ok(json!({
        "schema_version": 1,
        "scope": scope_payload(fixture),
        "activity_id": fixture.activity_id.into_uuid(),
        "goal_id": fixture.attribution.goal_id().into_uuid(),
        "expected_goal_created_at_ms": goal.timestamps().created_at().get(),
        "expected_goal_revision": fixture.attribution.expected_goal_revision().get(),
        "dag_revision": fixture.attribution.dag_revision().get(),
        "node_id": fixture.attribution.node_id().into_uuid(),
        "expected_node_revision": fixture.attribution.expected_node_revision().get(),
        "completion_request_id": completion_request_id.to_string(),
        "execution_id": execution_id.map(ExecutionId::into_uuid),
        "provider_snapshot_id": provider_snapshot_id,
    }))
}

async fn start_backend(
    fixture: &Fixture,
) -> Result<(forge_backend::AppState, SocketAddr), Box<dyn std::error::Error>> {
    let state = assemble_fixture(
        backend_config()?,
        fixture,
        &fixture.root.join("product-cache"),
        delegated_destination_id(fixture)?,
    )?;
    let address = serve(state.clone()).await?;
    Ok((state, address))
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_http_node_receipt_binds_terminal_execution_and_sealed_workspace_manifests()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = prepare_fixture()?;
    install_test_rust_ci_capability(&mut fixture)?;
    let execution_id = approved_execution(&fixture)?;
    wait_for_terminal(&fixture, execution_id).await?;
    let (state, address) = start_backend(&fixture).await?;

    let fake_report_snapshot = Uuid::now_v7();
    let report_at = timestamp_now()?;
    let (report_status, report) = post_command(
        address,
        "agent.publish_work",
        json!({
            "scope": scope_payload(&fixture),
            "activity_id": fixture.activity_id.into_uuid(),
            "session_id": fixture.session_id.into_uuid(),
            "principal": {"kind":"trusted_stdio"},
            "agent_id": fixture.agent_id.into_uuid(),
            "update_id": Uuid::now_v7(),
            "sequence": next_work_update_sequence(&fixture)?,
            "phase": "completed",
            "summary": format!("self-reported model=fake-model snapshot={fake_report_snapshot}"),
            "evidence_refs": [],
            "observed_at_ms": report_at.get(),
        }),
    )
    .await?;
    assert_eq!(report_status, 200, "untrusted work report: {report}");

    let completion_request_id = Uuid::now_v7();
    let provider_snapshot_id = Uuid::now_v7();
    let complete_payload = json!({
        "scope": scope_payload(&fixture),
        "activity_id": fixture.activity_id.into_uuid(),
        "actor": {
            "workspace_id": fixture.scope.workspace_id().into_uuid(),
            "session_id": fixture.session_id.into_uuid(),
            "principal": {"kind":"trusted_stdio"},
        },
        "goal_id": fixture.attribution.goal_id().into_uuid(),
        "expected_goal_revision": fixture.attribution.expected_goal_revision().get(),
        "expected_dag_revision": fixture.attribution.dag_revision().get(),
        "node_id": fixture.attribution.node_id().into_uuid(),
        "expected_node_revision": fixture.attribution.expected_node_revision().get(),
        "execution_id": execution_id.into_uuid(),
        "provider_snapshot_id": provider_snapshot_id,
        "observed_at_ms": timestamp_now()?.get(),
    });
    let (complete_status, complete) = post_command_with_request_id(
        address,
        "node.complete",
        completion_request_id,
        complete_payload.clone(),
    )
    .await?;
    assert_eq!(complete_status, 200, "node.complete: {complete}");
    assert_eq!(complete["result"]["state"], "Completed");
    assert_eq!(
        complete["result"]["node_revision"],
        fixture.attribution.expected_node_revision().get() + 1
    );

    let receipt_payload = receipt_get_payload(
        &fixture,
        completion_request_id,
        Some(execution_id),
        Some(provider_snapshot_id),
    )?;
    let (status, receipt) =
        post_command(address, "dag.node_receipt.get", receipt_payload.clone()).await?;
    assert_eq!(status, 200, "dag.node_receipt.get: {receipt}");
    let result = &receipt["result"];
    assert_eq!(result["schema_version"], 1);
    assert_eq!(result["receipt"]["kind"], "found");
    assert_eq!(result["receipt"]["state"], "sealed");
    assert_eq!(result["attempt"]["kind"], "forge_execution");
    assert_eq!(
        result["attempt"]["execution_id"],
        json!(execution_id.into_uuid())
    );
    assert_eq!(
        result["attempt"]["provider_snapshot"]["kind"],
        "caller_correlation"
    );
    assert_eq!(
        result["attempt"]["provider_snapshot"]["snapshot_id"],
        json!(provider_snapshot_id)
    );
    assert_eq!(
        result["attempt"]["provider_snapshot"]["trust"],
        "unverified"
    );
    assert_eq!(result["execution"]["kind"], "found");
    assert_eq!(result["execution"]["record"]["terminal"], true);
    assert_eq!(result["execution"]["record"]["outcome"]["status"], "exited");
    assert!(
        result["execution"]["record"]["outcome"]["exit_code"]
            .as_i64()
            .is_some_and(|code| code != 0)
    );
    assert_eq!(
        result["execution"]["record"]["verification"]["state"],
        "terminal"
    );
    assert_eq!(
        result["execution"]["record"]["verification"]["disposition"],
        "rejected"
    );
    assert_eq!(result["execution"]["stdout_capture"]["kind"], "complete");
    assert_eq!(
        result["execution"]["stdout_capture"]["digest_algorithm"],
        "sha256"
    );
    let mut expected_stdout = Sha256::new();
    expected_stdout.update(b"forge.execution.stdout.capture.v1\0");
    expected_stdout.update(STDOUT.as_bytes());
    assert_eq!(
        result["execution"]["stdout_capture"]["digest"],
        format!("{:x}", expected_stdout.finalize())
    );
    assert_eq!(result["handoff"]["kind"], "found");
    assert_eq!(
        result["handoff"]["preimage_source"],
        "node_workspace_input_manifest"
    );
    assert_eq!(result["handoff"]["preimage_is_live_write_authority"], false);
    assert_eq!(
        result["handoff"]["live_application_binding"]["kind"],
        "unknown"
    );
    assert_eq!(
        result["handoff"]["input_manifest"]["tree_blake3"],
        result["handoff"]["output_manifest"]["tree_blake3"]
    );
    assert_eq!(result["handoff"]["upserted_paths"]["count"], 0);
    assert_eq!(result["handoff"]["deleted_paths"]["count"], 0);
    assert_eq!(result["node_acceptance"]["kind"], "unknown");
    assert_eq!(result["goal_settlement"]["kind"], "absent");
    assert_eq!(result["goal_settlement"]["attempt_proof"], false);
    assert!(!receipt.to_string().contains("fake-model"));
    assert!(
        !receipt
            .to_string()
            .contains(&fake_report_snapshot.to_string())
    );
    assert!(
        !result
            .as_object()
            .is_some_and(|value| value.contains_key("actual_model"))
    );

    let mut wrong_goal_lifetime = receipt_payload.clone();
    let expected_created_at = wrong_goal_lifetime["expected_goal_created_at_ms"]
        .as_i64()
        .ok_or("receipt query Goal creation timestamp is missing")?;
    wrong_goal_lifetime["expected_goal_created_at_ms"] = json!(expected_created_at + 1);
    let (lifetime_status, lifetime_conflict) =
        post_command(address, "dag.node_receipt.get", wrong_goal_lifetime).await?;
    assert_ne!(
        lifetime_status, 200,
        "readback accepted a different Goal lifetime: {lifetime_conflict}"
    );

    let (replay_status, replay) = post_command_with_request_id(
        address,
        "node.complete",
        completion_request_id,
        complete_payload.clone(),
    )
    .await?;
    assert_eq!(replay_status, 200, "exact node.complete replay: {replay}");
    assert_eq!(replay["result"]["state"], "Completed");
    let mut mismatching_replay = complete_payload;
    mismatching_replay["provider_snapshot_id"] = json!(Uuid::now_v7());
    let (mismatch_status, mismatch) = post_command_with_request_id(
        address,
        "node.complete",
        completion_request_id,
        mismatching_replay,
    )
    .await?;
    assert_ne!(
        mismatch_status, 200,
        "mismatching replay was accepted: {mismatch}"
    );

    let shutdown = state.shutdown(Duration::from_secs(5)).await;
    assert!(
        shutdown.is_successful(),
        "backend shutdown did not complete"
    );
    let snapshot_cleanup = restore_fixture_verification_directories(
        &fixture
            .workspace_root
            .join(".heterarchy-forge/artifacts/verification"),
        0,
    );
    let fixture_shutdown = fixture.shutdown();
    snapshot_cleanup?;
    fixture_shutdown?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_http_legacy_completed_node_rows_migrate_without_receipt_backfill()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = prepare_fixture()?;
    install_test_rust_ci_capability(&mut fixture)?;
    let execution_id = approved_execution(&fixture)?;
    wait_for_terminal(&fixture, execution_id).await?;
    let layout = WorkspaceStateLayout::inspect_existing(&fixture.workspace_root)?
        .ok_or("fixture Workspace layout is missing")?;
    let observed_at = timestamp_now()?;
    let node_worktrees_root = fixture
        .workspace_root
        .parent()
        .ok_or("fixture workspace root missing parent")?
        .join("node-worktrees");
    let _old_handoff = forge_workspace::complete_and_handoff_node_workspace_in(
        &layout,
        &node_worktrees_root,
        fixture.scope.workspace_id(),
        fixture.attribution.goal_id(),
        fixture.attribution.dag_revision(),
        fixture.attribution.node_id(),
        &[],
        &[],
        observed_at,
    )?;
    let mut store = WorkspaceStore::open_existing(&layout)?;
    let old_completed_node = store.complete_dag_node_authorized(
        forge_persistence::DagNodeTransition::new(
            forge_persistence::DagTransitionScope::new(
                fixture.scope.workspace_id(),
                fixture.activity_id,
                fixture.attribution.goal_id(),
                fixture.attribution.expected_goal_revision(),
                fixture.attribution.dag_revision(),
            ),
            fixture.attribution.node_id(),
            fixture.attribution.expected_node_revision(),
            observed_at,
        ),
        fixture.session_id,
        AuthenticatedPrincipal::TrustedStdio,
        observed_at,
    )?;
    assert_eq!(
        *old_completed_node.lifecycle(),
        forge_domain::DagNodeLifecycle::Completed
    );
    drop(store);

    let legacy_fingerprint = layout.root_binding()?.legacy_fingerprint().into_bytes();
    let connection = rusqlite::Connection::open(layout.database_path())?;
    connection.execute_batch(
        "DROP TABLE dag_node_candidate_verifications;
         DROP TABLE dag_node_candidates;
         DROP TABLE goal_dag_node_verification_paths;
         DROP TABLE goal_dag_node_verification_declarations;
         DROP TABLE dag_node_completion_receipts;
         DROP TABLE IF EXISTS workspace_root_binding;",
    )?;
    let updated = connection.execute(
        "UPDATE workspace SET root_fingerprint = ?1 WHERE singleton = 1",
        rusqlite::params![legacy_fingerprint.as_slice()],
    )?;
    assert_eq!(updated, 1);
    connection.pragma_update(None, "user_version", 74_i64)?;
    drop(connection);

    let (state, address) = start_backend(&fixture).await?;
    let completion_request_id = Uuid::now_v7();
    let payload = receipt_get_payload(&fixture, completion_request_id, Some(execution_id), None)?;
    let (status, response) = post_command(address, "dag.node_receipt.get", payload).await?;
    assert_eq!(status, 200, "legacy receipt readback: {response}");
    assert_eq!(response["result"]["receipt"]["kind"], "absent");
    assert_eq!(response["result"]["attempt"]["kind"], "unknown");
    assert_eq!(response["result"]["execution"]["kind"], "unknown");
    assert_eq!(response["result"]["handoff"]["kind"], "unknown");
    assert_eq!(response["result"]["node_state"]["kind"], "unknown");

    let reopened = WorkspaceStore::open_existing(&layout)?;
    assert_eq!(
        reopened.health()?.schema_version(),
        forge_persistence::CURRENT_WORKSPACE_SCHEMA_VERSION
    );
    let migrated = fixture
        .client
        .dag_get_revision(
            fixture.scope.clone(),
            fixture.attribution.goal_id(),
            fixture.attribution.dag_revision(),
        )?
        .ok_or("legacy DAG row disappeared during additive migration")?;
    let migrated_node = migrated
        .nodes()
        .iter()
        .find(|node| node.id() == fixture.attribution.node_id())
        .ok_or("legacy completed node disappeared during migration")?;
    assert_eq!(
        *migrated_node.lifecycle(),
        forge_domain::DagNodeLifecycle::Completed
    );
    assert!(
        reopened
            .dag_node_completion_receipt(completion_request_id)?
            .is_none()
    );

    let shutdown = state.shutdown(Duration::from_secs(5)).await;
    assert!(
        shutdown.is_successful(),
        "backend shutdown did not complete"
    );
    let snapshot_cleanup = restore_fixture_verification_directories(
        &fixture
            .workspace_root
            .join(".heterarchy-forge/artifacts/verification"),
        0,
    );
    let fixture_shutdown = fixture.shutdown();
    snapshot_cleanup?;
    fixture_shutdown?;
    Ok(())
}
