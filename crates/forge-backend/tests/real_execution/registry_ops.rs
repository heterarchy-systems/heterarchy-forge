//! `location.register`, `location.list` and `/readyz` over a real control worker.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn location_topology_ops_serve_over_real_control() -> Result<(), Box<dyn Error>> {
    let root = TestRoot::new("registry")?;
    let extra_root = root.0.join("extra-location");
    fs::create_dir_all(&extra_root)?;
    let host = root.serve().await?;
    let address = host.address;

    let extra_id = Uuid::now_v7();
    let (status, response) = register_location(address, extra_id, &extra_root).await?;
    assert_eq!(status, 200, "location.register response: {response}");
    assert_eq!(response["ok"], true);
    assert_eq!(response["result"]["state"], "enabled");
    assert_eq!(response["result"]["revision"], 1);

    // Duplicate root: typed durable conflict, not generic unavailability.
    let (status, response) = register_location(address, Uuid::now_v7(), &extra_root).await?;
    assert_eq!(status, 409, "duplicate root response: {response}");
    assert_eq!(response["error"]["code"], "WORKSPACE_ROOT_CONFLICT");

    // Duplicate identity with a fresh existing path: the other typed conflict.
    let other_path = root.0.join("other-path");
    fs::create_dir_all(&other_path)?;
    let (status, response) = register_location(address, extra_id, &other_path).await?;
    assert_eq!(status, 409, "duplicate identity response: {response}");
    assert_eq!(response["error"]["code"], "WORKSPACE_IDENTITY_CONFLICT");

    // Registration is visible to the read-only list op.
    let (status, response) = post_command(address, "location.list", json!({})).await?;
    assert_eq!(status, 200, "location.list response: {response}");
    let listed = response["result"]["entries"]
        .as_array()
        .ok_or("location entries missing")?;
    assert!(
        listed
            .iter()
            .any(|entry| entry["location_id"] == json!(extra_id)),
        "registered Location missing from location.list: {listed:?}"
    );

    // Readiness proves the control dependency answers; liveness stays plain.
    let (status, ready) = get(address, "/readyz").await?;
    assert_eq!(status, 200, "readyz response: {ready}");
    let ready: Value = serde_json::from_str(&ready)?;
    assert_eq!(ready["ready"], true);
    assert_eq!(ready["checks"]["control_worker"]["ready"], true);
    assert_eq!(get(address, "/healthz").await?, (200, "ok".to_owned()));
    host.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registry_failures_are_unavailable_or_unknown_never_invalid_input()
-> Result<(), Box<dyn Error>> {
    let root = TestRoot::new("registry-failure")?;
    let project = root.0.join("project");
    fs::create_dir_all(&project)?;
    let host = root.serve().await?;
    let address = host.address;
    let database = root.0.join("registry.sqlite3");
    let id = Uuid::now_v7();

    // A second hard link fails the file check before anything is written.
    let link = root.0.join("second-link");
    fs::hard_link(&database, &link)?;
    let removal = json!({"location_id": id, "expected_revision": 1, "mode": {"kind": "list_only"}});
    for (status, reply) in [
        register_location(address, id, &project).await?,
        post_command(address, "location.list", json!({})).await?,
        post_command(address, "location.remove", removal).await?,
    ] {
        assert_eq!(status, 409, "{reply}");
        assert_eq!(reply["error"]["code"], "FORGE_UNAVAILABLE", "{reply}");
        assert_eq!(reply["error"]["retryable"], false);
        assert_eq!(reply["error"]["recovery_action"], "inspect_workspace");
    }
    fs::remove_file(&link)?;
    assert_eq!(listed(address).await?, json!([]));

    // The deferred foreign key fails only when the registration commits.
    let other = rusqlite::Connection::open(&database)?;
    other.execute_batch(
        "CREATE TABLE parent (id INTEGER PRIMARY KEY);
         CREATE TABLE child (
             parent INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED
         );
         CREATE TRIGGER fail_commit AFTER INSERT ON locations
         BEGIN INSERT INTO child VALUES (1); END;",
    )?;
    let (status, unknown) = register_location(address, id, &project).await?;
    assert_eq!(status, 202, "{unknown}");
    assert_eq!(unknown["error"]["code"], "UNKNOWN_OUTCOME");
    assert_eq!(unknown["error"]["retryable"], false);
    assert_eq!(unknown["error"]["recovery_action"], "read_back");
    assert_eq!(unknown["error"]["readback"], Value::Null);
    other.execute_batch("DROP TRIGGER fail_commit")?;
    assert_eq!(listed(address).await?, json!([]));
    let (status, registered) = register_location(address, id, &project).await?;
    assert_eq!(status, 200, "{registered}");
    host.stop().await
}

async fn listed(address: SocketAddr) -> Result<Value, Box<dyn Error>> {
    let (status, reply) = post_command(address, "location.list", json!({})).await?;
    assert_eq!(status, 200, "{reply}");
    Ok(reply["result"]["entries"].clone())
}

async fn register_location(
    address: SocketAddr,
    location_id: Uuid,
    path: &Path,
) -> Result<(u16, Value), Box<dyn Error>> {
    post_command(
        address,
        "location.register",
        json!({
            "location_id": location_id,
            "name": "extra",
            "path": path.to_string_lossy(),
            "observed_at_ms": 1,
        }),
    )
    .await
}
