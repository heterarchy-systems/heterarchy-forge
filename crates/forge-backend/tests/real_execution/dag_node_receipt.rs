use super::*;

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

fn receipt_get_payload(
    fixture: &Fixture,
    completion_request_id: Uuid,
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
        "execution_id": null,
        "provider_snapshot_id": provider_snapshot_id,
    }))
}

async fn start_backend(
    fixture: &Fixture,
) -> Result<(forge_backend::AppState, SocketAddr), Box<dyn std::error::Error>> {
    let state = assemble_fixture(
        backend_config()?,
        fixture,
        delegated_destination_id(fixture)?,
    )?;
    let address = serve(state.clone()).await?;
    Ok((state, address))
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_http_node_receipt_binds_the_provider_snapshot_and_sealed_workspace_manifests()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = prepare_fixture()?;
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
        "execution_id": null,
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

    let receipt_payload =
        receipt_get_payload(&fixture, completion_request_id, Some(provider_snapshot_id))?;
    let (status, receipt) =
        post_command(address, "dag.node_receipt.get", receipt_payload.clone()).await?;
    assert_eq!(status, 200, "dag.node_receipt.get: {receipt}");
    let result = &receipt["result"];
    assert_eq!(result["schema_version"], 1);
    assert_eq!(result["receipt"]["kind"], "found");
    assert_eq!(result["receipt"]["state"], "sealed");
    assert_eq!(result["attempt"]["kind"], "unknown");
    assert_eq!(result["attempt"]["reason"], "forge_execution_id_absent");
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
    assert_eq!(result["execution"]["kind"], "absent");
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
    fixture.shutdown()?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_http_legacy_completed_node_rows_migrate_without_receipt_backfill()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = prepare_fixture()?;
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
    let payload = receipt_get_payload(&fixture, completion_request_id, None)?;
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
    fixture.shutdown()?;
    Ok(())
}
