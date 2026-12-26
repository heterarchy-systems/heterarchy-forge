//! `location.remove` over HTTP: the listing changes, the project never does.

use forge_control::{
    RegisterLocationRequest, WorkspaceRegistrationOutcome, WorkspaceRegistrationRequest,
};
use forge_domain::{LocationState, TimestampMillis, WorkspaceId};

use super::*;

const PRESERVED: [&str; 3] = [".git", ".agents", "src"];

/// Register one project Location whose root is also a registered Workspace.
fn register_project(
    client: &ForgeControlClient,
    root: &Path,
) -> Result<LocationId, Box<dyn Error>> {
    for child in PRESERVED {
        fs::create_dir_all(root.join(child))?;
        fs::write(root.join(child).join("preserved"), child)?;
    }
    let id = LocationId::from_uuid(Uuid::now_v7());
    let location = client.register_location(RegisterLocationRequest {
        id,
        name: "removal".to_owned(),
        selected_path: root.to_path_buf(),
        observed_at: TimestampMillis::new(1)?,
    })?;
    let locator = WorkspaceLocator::new(id, location.revision(), ".")?;
    let probe = client.probe_workspace_registration(locator.clone())?;
    let outcome = client.register_workspace(WorkspaceRegistrationRequest::new(
        locator,
        WorkspaceId::from_uuid(Uuid::now_v7()),
        probe.root_fingerprint,
        TimestampMillis::new(2)?,
    )?)?;
    assert!(matches!(
        outcome,
        WorkspaceRegistrationOutcome::Confirmed(_)
    ));
    Ok(id)
}

fn assert_project_untouched(root: &Path, database: &[u8]) -> Result<(), Box<dyn Error>> {
    for child in PRESERVED {
        assert_eq!(
            fs::read_to_string(root.join(child).join("preserved"))?,
            child
        );
    }
    assert_eq!(
        fs::read(root.join(".heterarchy-forge/state.sqlite3"))?,
        database
    );
    Ok(())
}

fn state_of(client: &ForgeControlClient, id: LocationId) -> Result<LocationState, Box<dyn Error>> {
    Ok(client
        .location_list()?
        .iter()
        .find(|location| location.id() == id)
        .ok_or("removed Location must stay in the registry")?
        .state())
}

fn list_only(id: LocationId, expected_revision: i64) -> Value {
    json!({
        "location_id": id.into_uuid(),
        "expected_revision": expected_revision,
        "mode": {"kind": "list_only"},
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_only_removal_is_fenced_replayable_and_leaves_the_project_alone()
-> Result<(), Box<dyn Error>> {
    let root = TestRoot::new("removal")?;
    let project = root.0.join("project");
    let host = root.serve().await?;
    let id = register_project(&host.client, &project)?;
    let database = fs::read(project.join(".heterarchy-forge/state.sqlite3"))?;

    let request = command_request("location.remove", &list_only(id, 1), None);
    let (status, denied) = read_response(send(host.address, &request).await?).await?;
    assert_eq!(status, 400);
    assert!(denied.contains("AUTH_FAILED"), "{denied}");
    let (status, future) = post_command(host.address, "location.remove", list_only(id, 2)).await?;
    assert_eq!(status, 409, "{future}");
    let mut purge = list_only(id, 1);
    purge["mode"]["kind"] = json!("purge_missing");
    let (status, unsupported) = post_command(host.address, "location.remove", purge).await?;
    assert_eq!(status, 400, "{unsupported}");
    assert_eq!(state_of(&host.client, id)?, LocationState::Enabled);

    let (status, removed) = post_command(host.address, "location.remove", list_only(id, 1)).await?;
    assert_eq!(status, 200, "{removed}");
    let result = &removed["result"];
    assert_eq!(result["cleanup"], "listing_only");
    assert_eq!(result["retry_authorized"], false);
    assert_eq!(result["request_equivalence_proven"], false);
    assert_eq!(result["location"]["location_id"], json!(id.into_uuid()));
    assert_eq!(result["location"]["state"], "disabled");
    assert_eq!(result["location"]["revision"], 2);
    assert_eq!(state_of(&host.client, id)?, LocationState::Disabled);

    let (status, stale) = post_command(host.address, "location.remove", list_only(id, 1)).await?;
    assert_eq!(status, 409, "{stale}");
    assert_eq!(stale["error"]["code"], "STALE_REVISION");
    let (status, replay) = post_command(host.address, "location.remove", list_only(id, 2)).await?;
    assert_eq!(status, 200, "{replay}");
    assert_eq!(replay["result"], removed["result"]);

    assert_project_untouched(&project, &database)?;
    host.stop().await
}

/// The worker is inside a command once a queued read goes unanswered.
async fn wait_until_worker_is_busy(client: &ForgeControlClient) {
    loop {
        let reader = client.clone();
        let read = tokio::task::spawn_blocking(move || reader.location_list());
        if tokio::time::timeout(Duration::from_millis(100), read)
            .await
            .is_err()
        {
            return;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadline_or_disconnect_after_admission_still_commits_the_removal()
-> Result<(), Box<dyn Error>> {
    let root = TestRoot::new("removal-lost-reply")?;
    let host = root
        .serve_with(backend_config()?.with_command_deadline(Duration::from_secs(1)))
        .await?;
    let writer = rusqlite::Connection::open(root.0.join("registry.sqlite3"))?;

    for disconnect in [false, true] {
        let project = root.0.join(format!("project-{disconnect}"));
        let id = register_project(&host.client, &project)?;
        // The removal waits on this transaction, so its reply cannot arrive.
        writer.execute_batch("BEGIN IMMEDIATE")?;
        let request = command_request("location.remove", &list_only(id, 1), Some(SECRET));
        let stream = send(host.address, &request).await?;
        if disconnect {
            wait_until_worker_is_busy(&host.client).await;
            drop(stream);
        } else {
            let (status, body) = read_response(stream).await?;
            assert_eq!(status, 202, "{body}");
            let reply: Value = serde_json::from_str(&body)?;
            assert_eq!(reply["error"]["code"], "UNKNOWN_OUTCOME");
            assert_eq!(
                reply["error"]["readback"],
                json!({
                    "kind": "location_removal",
                    "location_id": id.into_uuid(),
                    "expected_revision": 1,
                    "mode": "list_only",
                    "expected_root_fingerprint": null,
                    "expected_state": null,
                })
            );
        }
        writer.execute_batch("ROLLBACK")?;
        assert_eq!(state_of(&host.client, id)?, LocationState::Disabled);
    }
    host.stop().await
}
