//! Actual HTTP administrative bootstrap with lossless locator/identity fences.

use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStringExt;

#[cfg(target_os = "linux")]
fn registration_relative_root() -> PathBuf {
    // Linux retains the invalid-byte fixture to exercise the lossless native
    // locator codec over a real HTTP registration round trip.
    PathBuf::from(std::ffi::OsString::from_vec(b"workspace-\xff".to_vec()))
}

#[cfg(target_os = "macos")]
fn registration_relative_root() -> PathBuf {
    // APFS rejects invalid UTF-8 path components, so macOS uses a valid
    // multibyte name while retaining the native-path HTTP/readback coverage.
    PathBuf::from("workspace-多字节")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::too_many_lines,
    reason = "One linear real-listener proof preserves registration, replay, physical/revision fences and read-only assertion ordering."
)]
async fn registration_probe_register_replay_and_fences_use_the_application_owner()
-> Result<(), Box<dyn Error>> {
    let root = TestRoot::new("registration")?;
    let location_root = root.0.join("location");
    let relative = registration_relative_root();
    let workspace_root = location_root.join(&relative);
    fs::create_dir_all(&workspace_root)?;
    let host = root.serve().await?;
    let address = host.address;
    let location_id = Uuid::now_v7();
    let (status, _) = post_command(
        address,
        "location.register",
        json!({
            "location_id": location_id, "name": "registered via HTTP",
            "path": location_root.to_str().ok_or("fixture Location path not UTF-8")?,
            "observed_at_ms": 1,
        }),
    )
    .await?;
    assert_eq!(status, 200);
    let locator = WorkspaceLocator::new(
        LocationId::from_uuid(location_id),
        LocationRevision::INITIAL,
        &relative,
    )?;
    let (status, probe) = post_command(
        address,
        "workspace.registration_probe",
        json!({ "locator": locator.encode() }),
    )
    .await?;
    assert_eq!(status, 200, "{probe}");
    assert_eq!(probe["result"]["workspace"], Value::Null);
    assert!(!workspace_root.join(".heterarchy-forge").exists());
    // `workspace.resolve` takes a UTF-8 root and the Linux fixture name is not UTF-8, so the
    // folder without Forge state is a sibling with a plain name.
    fs::create_dir_all(location_root.join("no-forge-state"))?;
    let (_, unregistered) = post_command(
        address,
        "workspace.resolve",
        json!({
            "location_id": location_id, "expected_revision": 1,
            "relative_root": "no-forge-state",
        }),
    )
    .await?;
    assert_eq!(unregistered["error"]["code"], "WORKSPACE_NOT_REGISTERED");
    let proposed = Uuid::now_v7();
    let request = json!({
        "locator": locator.encode(), "proposed_workspace_id": proposed,
        "expected_root_fingerprint": probe["result"]["root_fingerprint"],
        "observed_at_ms": 2,
    });
    let mut wrong_fingerprint = request.clone();
    wrong_fingerprint["expected_root_fingerprint"] = json!("00".repeat(16));
    let (status, denied) = post_command(address, "workspace.register", wrong_fingerprint).await?;
    assert_eq!(status, 409, "{denied}");
    assert_eq!(denied["error"]["code"], "WORKSPACE_ROOT_CONFLICT");
    assert!(!workspace_root.join(".heterarchy-forge").exists());
    let mut invalid_identity = request.clone();
    invalid_identity["proposed_workspace_id"] = json!(Uuid::nil());
    assert_eq!(
        post_command(address, "workspace.register", invalid_identity)
            .await?
            .0,
        400
    );
    assert!(!workspace_root.join(".heterarchy-forge").exists());

    let (status, registered) = post_command(address, "workspace.register", request.clone()).await?;
    assert_eq!(status, 200, "{registered}");
    assert_eq!(registered["result"]["status"], "confirmed");
    assert_eq!(
        registered["result"]["workspace"]["workspace_id"],
        json!(proposed)
    );
    let native_path = URL_SAFE_NO_PAD.decode(
        registered["result"]["workspace"]["root_path_base64"]
            .as_str()
            .ok_or("native root path missing")?,
    )?;
    assert_eq!(
        native_path,
        fs::canonicalize(&workspace_root)?.as_os_str().as_bytes()
    );
    let database = workspace_root.join(".heterarchy-forge/state.sqlite3");
    let before_probe = fs::read(&database)?;
    let (_, current) = post_command(
        address,
        "workspace.registration_probe",
        json!({"locator": locator.encode()}),
    )
    .await?;
    assert_eq!(
        current["result"]["workspace"],
        registered["result"]["workspace"]
    );
    assert_eq!(fs::read(&database)?, before_probe);
    let (_, replay) = post_command(address, "workspace.register", request.clone()).await?;
    assert_eq!(replay["result"], registered["result"]);
    let mut another_proposal = request.clone();
    another_proposal["proposed_workspace_id"] = json!(Uuid::now_v7());
    another_proposal["observed_at_ms"] = json!(3);
    let (_, reopened) = post_command(address, "workspace.register", another_proposal).await?;
    assert_eq!(
        reopened["result"]["workspace"],
        registered["result"]["workspace"]
    );

    let (status, inventory) = post_command(
        address,
        "workspace.inventory",
        json!({
            "location_id": location_id, "expected_revision": 1,
        }),
    )
    .await?;
    assert_eq!(status, 200, "{inventory}");
    let entries = inventory["result"]["entries"]
        .as_array()
        .ok_or("inventory entries missing")?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["locator"], locator.encode());
    assert_eq!(entries[0]["workspace"]["workspace_id"], json!(proposed));
    assert_eq!(fs::read(&database)?, before_probe);

    // A symlink substitution is not a selectable Workspace, even inside the Location.
    let alias = location_root.join("alias");
    std::os::unix::fs::symlink(&workspace_root, &alias)?;
    let alias_locator = WorkspaceLocator::new(
        LocationId::from_uuid(location_id),
        LocationRevision::INITIAL,
        "alias",
    )?;
    assert_ne!(
        post_command(
            address,
            "workspace.registration_probe",
            json!({"locator": alias_locator.encode()})
        )
        .await?
        .0,
        200
    );
    // A restarted host serves the same registered state.
    host.stop().await?;
    let host = root.serve().await?;
    let address = host.address;
    let (status, restarted) = post_command(
        address,
        "workspace.registration_probe",
        json!({"locator": locator.encode()}),
    )
    .await?;
    assert_eq!(status, 200, "{restarted}");
    assert_eq!(restarted["result"], current["result"]);

    let (status, _) = post_command(
        address,
        "location.remove",
        json!({
            "location_id": location_id, "expected_revision": 1, "mode": {"kind": "list_only"},
        }),
    )
    .await?;
    assert_eq!(status, 200);
    let (status, revision_rejection) = post_command(address, "workspace.register", request).await?;
    assert_eq!(status, 409);
    assert_eq!(revision_rejection["error"]["code"], "STALE_REVISION");
    assert_eq!(fs::read(&database)?, before_probe);

    host.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_workspace_files_are_definite_errors_and_stay_unchanged()
-> Result<(), Box<dyn Error>> {
    const OUTDATED: &str = "the Workspace schema is outdated and unsupported";
    const TOO_NEW: &str = "the Workspace schema is newer than this Forge supports";
    const UNAVAILABLE: &str = "the Workspace state is unavailable";
    let root = TestRoot::new("refused-registration")?;
    let project = root.0.join("location/project");
    fs::create_dir_all(&project)?;
    let host = root.serve().await?;
    let location_id = Uuid::now_v7();
    let (status, _) = post_command(
        host.address,
        "location.register",
        json!({
            "location_id": location_id, "name": "refused files",
            "path": root.0.join("location").to_str().ok_or("fixture path not UTF-8")?,
            "observed_at_ms": 1,
        }),
    )
    .await?;
    assert_eq!(status, 200);
    let locator = json!({
        "locator": WorkspaceLocator::new(
            LocationId::from_uuid(location_id),
            LocationRevision::INITIAL,
            "project",
        )?.encode(),
    });
    let (_, probe) = post_command(
        host.address,
        "workspace.registration_probe",
        locator.clone(),
    )
    .await?;
    let mut request = locator.clone();
    request["proposed_workspace_id"] = json!(Uuid::now_v7());
    request["expected_root_fingerprint"] = probe["result"]["root_fingerprint"].clone();
    request["observed_at_ms"] = json!(2);
    let (status, _) = post_command(host.address, "workspace.register", request.clone()).await?;
    assert_eq!(status, 200);
    let database = project.join(".heterarchy-forge/state.sqlite3");
    let registered = fs::read(&database)?;

    for (sql, message) in [
        ("PRAGMA user_version = 78", OUTDATED),
        ("PRAGMA user_version = 81", TOO_NEW),
        ("PRAGMA application_id = 1", UNAVAILABLE),
        ("PRAGMA application_id = 0", UNAVAILABLE),
        ("ALTER TABLE workspace ADD COLUMN extra", UNAVAILABLE),
        ("", UNAVAILABLE),
    ] {
        if sql.is_empty() {
            fs::write(&database, b"not an SQLite file")?;
        } else {
            fs::write(&database, &registered)?;
            rusqlite::Connection::open(&database)?.execute_batch(sql)?;
        }
        let before = fs::read(&database)?;
        for (op, payload) in [
            ("workspace.registration_probe", &locator),
            ("workspace.register", &request),
        ] {
            let (status, reply) = post_command(host.address, op, payload.clone()).await?;
            assert_eq!(status, 409, "{op} after {sql}: {reply}");
            assert_eq!(reply["error"]["code"], "FORGE_UNAVAILABLE");
            assert_eq!(reply["error"]["message"], message, "{op} after {sql}");
            assert_eq!(reply["error"]["recovery_action"], "inspect_workspace");
            assert_eq!(reply["error"]["readback"], Value::Null);
            assert_eq!(fs::read(&database)?, before, "{op} after {sql}");
        }
    }
    host.stop().await
}
