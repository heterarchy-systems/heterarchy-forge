use super::*;

const RECEIPT_REFS_OP: &str = "dag.node_receipt_refs.list_current";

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

fn list_payload(fixture: &Fixture, goal_created_at: TimestampMillis) -> Value {
    json!({
        "schema_version": 1,
        "scope": scope_payload(fixture),
        "activity_id": fixture.activity_id.into_uuid(),
        "goal_id": fixture.attribution.goal_id().into_uuid(),
        "expected_goal_created_at_ms": goal_created_at.get(),
        "expected_goal_revision": fixture.attribution.expected_goal_revision().get(),
        "expected_dag_revision": fixture.attribution.dag_revision().get(),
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

#[allow(clippy::too_many_lines, clippy::similar_names)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_http_current_receipt_refs_are_known_or_absent_for_exact_generations()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = prepare_fixture()?;
    let goal = fixture
        .client
        .goal_get(
            fixture.scope.clone(),
            fixture.activity_id,
            fixture.attribution.goal_id(),
        )?
        .ok_or("fixture Goal is missing")?;
    let goal_created_at = goal.timestamps().created_at();
    let state = assemble_fixture(
        backend_config()?,
        &fixture,
        &fixture.root.join("product-cache"),
        delegated_destination_id(&fixture)?,
    )?;
    let address = serve(state.clone()).await?;

    let (absent_status, absent) = post_command(
        address,
        RECEIPT_REFS_OP,
        list_payload(&fixture, goal_created_at),
    )
    .await?;
    assert_eq!(absent_status, 200, "current receipt refs: {absent}");
    assert_eq!(
        absent["result"]["identity"]["expected_goal_created_at_ms"],
        json!(goal_created_at.get())
    );
    assert_eq!(absent["result"]["nodes"].as_array().map(Vec::len), Some(1));
    let absent_node = &absent["result"]["nodes"][0];
    assert_eq!(
        absent_node["node_id"],
        json!(fixture.attribution.node_id().into_uuid())
    );
    assert_eq!(
        absent_node["node_revision"],
        json!(fixture.attribution.expected_node_revision().get())
    );
    assert_eq!(absent_node["receipt_ref"]["kind"], "absent");

    let node_workspace = fixture
        .client
        .dag_node_workspace(
            fixture.scope.clone(),
            fixture.attribution.goal_id(),
            fixture.attribution.dag_revision(),
            fixture.attribution.node_id(),
        )?
        .ok_or("active node workspace is missing")?;
    fs::write(
        node_workspace.worktree_path().join("receipt-ref.txt"),
        "sealed handoff\n",
    )?;
    let completion_request_id = Uuid::now_v7();
    let (complete_status, complete) = post_command_with_request_id(
        address,
        "node.complete",
        completion_request_id,
        json!({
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
            "provider_snapshot_id": null,
            "observed_at_ms": timestamp_now()?.get(),
        }),
    )
    .await?;
    assert_eq!(complete_status, 200, "node.complete: {complete}");
    assert_eq!(complete["result"]["state"], "Completed");

    let (known_status, known) = post_command(
        address,
        RECEIPT_REFS_OP,
        list_payload(&fixture, goal_created_at),
    )
    .await?;
    assert_eq!(known_status, 200, "current receipt refs: {known}");
    let known_node = &known["result"]["nodes"][0];
    assert_eq!(known_node["receipt_ref"]["kind"], "known");
    assert_eq!(
        known_node["receipt_ref"]["completion_request_id"],
        json!(completion_request_id)
    );
    assert_eq!(known_node["receipt_ref"]["state"], "sealed");
    assert_eq!(
        known_node["receipt_ref"]["expected_node_revision"],
        json!(fixture.attribution.expected_node_revision().get())
    );
    assert_eq!(
        known_node["receipt_ref"]["completed_node_revision"],
        complete["result"]["node_revision"]
    );
    assert_eq!(known_node["receipt_ref"]["execution_id"], Value::Null);
    assert_eq!(
        known_node["receipt_ref"]["provider_snapshot_id"],
        Value::Null
    );

    let wrong_goal_lifetime = TimestampMillis::new(goal_created_at.get() + 1)?;
    let (stale_status, stale) = post_command(
        address,
        RECEIPT_REFS_OP,
        list_payload(&fixture, wrong_goal_lifetime),
    )
    .await?;
    assert_ne!(
        stale_status, 200,
        "a mismatched Goal lifetime must fail closed: {stale}"
    );

    let shutdown = state.shutdown(Duration::from_secs(5)).await;
    assert!(
        shutdown.is_successful(),
        "backend shutdown did not complete"
    );
    fixture.shutdown()?;
    Ok(())
}
