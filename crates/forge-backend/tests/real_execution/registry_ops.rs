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
