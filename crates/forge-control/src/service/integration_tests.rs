use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use forge_domain::{
    EstablishWorkspace, LocationId, LocationRevision, LocationState, RegisteredWorkspace,
    SetLocationState, TimestampMillis, WorkspaceId, WorkspaceRoot,
};
use forge_persistence::{GlobalRegistry, WorkspaceStore};
use forge_wire::WorkspaceLocator;
use forge_workspace::{FORGE_GIT_PROGRAM, LocationService, WorkspaceStateLayout};
use uuid::Uuid;

use super::ForgeControl;
use crate::ControlErrorCode;
use crate::worker::{ControlClientError, ForgeControlWorker};

struct Fixture {
    control: ForgeControl,
    root: PathBuf,
    location_root: PathBuf,
    location_id: LocationId,
}

fn timestamp(value: i64) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    Ok(TimestampMillis::new(value)?)
}

fn fixture(label: &str) -> Result<Fixture, Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!("forge-control-{label}-{}", Uuid::now_v7()));
    let location_root = root.join("location");
    fs::create_dir_all(&location_root)?;
    let location_root = fs::canonicalize(location_root)?;
    let location_id = LocationId::from_uuid(Uuid::now_v7());
    let mut control = ForgeControl::new(GlobalRegistry::open(root.join("registry.sqlite3"))?);
    control.register_location(super::RegisterLocationRequest {
        id: location_id,
        name: "Fixture Location".to_owned(),
        selected_path: location_root.clone(),
        observed_at: timestamp(1)?,
    })?;
    Ok(Fixture {
        control,
        root,
        location_root,
        location_id,
    })
}

fn establish(
    fixture: &Fixture,
    relative: &str,
) -> Result<RegisteredWorkspace, Box<dyn std::error::Error>> {
    let workspace_root = fixture.location_root.join(relative);
    fs::create_dir_all(&workspace_root)?;
    let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
    let command = EstablishWorkspace::new(
        WorkspaceId::from_uuid(Uuid::now_v7()),
        fixture.location_id,
        WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
        layout.root_fingerprint()?,
        timestamp(2)?,
    );
    Ok(WorkspaceStore::open(&layout, &command)?.workspace()?)
}

#[test]
fn live_resolve_preserves_database_wal_and_git_exclude() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture("read-only")?;
    let init = Command::new(FORGE_GIT_PROGRAM)
        .arg("-C")
        .arg(&fixture.location_root)
        .arg("init")
        .status()?;
    assert!(init.success());
    let workspace = establish(&fixture, ".")?;
    let active_store = WorkspaceStore::open(
        &WorkspaceStateLayout::initialize(&fixture.location_root)?,
        &EstablishWorkspace::new(
            workspace.id(),
            fixture.location_id,
            workspace.root().clone(),
            workspace.root_fingerprint(),
            timestamp(2)?,
        ),
    )?;
    let read = |path: &Path| fs::read(fixture.location_root.join(path));
    let state = Path::new(".heterarchy-forge/state.sqlite3");
    let wal = Path::new(".heterarchy-forge/state.sqlite3-wal");
    let exclude = Path::new(".git/info/exclude");
    let before = (read(state)?, read(wal)?, read(exclude)?);

    let locator = WorkspaceLocator::new(fixture.location_id, LocationRevision::INITIAL, ".")?;
    let scope = fixture.control.resolve_workspace(
        fixture.location_id,
        LocationRevision::INITIAL,
        &locator,
    )?;
    assert_eq!(scope.workspace_id(), workspace.id());
    assert_eq!(scope.workspace_revision(), workspace.revision());

    assert!(
        before == (read(state)?, read(wal)?, read(exclude)?),
        "resolve changed Workspace state or Git exclude bytes"
    );
    drop(active_store);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn resolve_rejects_stale_location_revision_and_root_identity_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture("resolve")?;
    let workspace = establish(&fixture, "workspace")?;
    let resolve = |revision| -> Result<_, Box<dyn std::error::Error>> {
        let locator = WorkspaceLocator::new(fixture.location_id, revision, "workspace")?;
        Ok(fixture
            .control
            .resolve_workspace(fixture.location_id, revision, &locator))
    };
    assert_eq!(
        resolve(LocationRevision::INITIAL)??.workspace_id(),
        workspace.id()
    );

    let mut locations =
        LocationService::new(GlobalRegistry::open(fixture.root.join("registry.sqlite3"))?);
    let mut revision = LocationRevision::INITIAL;
    for state in [LocationState::Disabled, LocationState::Enabled] {
        revision = locations
            .set_location_state(&SetLocationState::new(
                fixture.location_id,
                revision,
                state,
                timestamp(3)?,
            ))?
            .revision();
        assert_eq!(
            resolve(LocationRevision::INITIAL)?
                .err()
                .map(|error| error.code()),
            Some(ControlErrorCode::LocationRevisionConflict)
        );
    }

    let old_root = fixture.location_root.join("workspace");
    let moved_root = fixture.root.join("moved-workspace");
    fs::rename(&old_root, &moved_root)?;
    fs::create_dir(&old_root)?;
    fs::rename(
        moved_root.join(".heterarchy-forge"),
        old_root.join(".heterarchy-forge"),
    )?;
    assert_eq!(
        resolve(revision)?.err().map(|error| error.code()),
        Some(ControlErrorCode::WorkspaceRootConflict)
    );
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn list_only_removal_preserves_files_and_rejects_stale_revision()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = fixture("removal")?;
    establish(&fixture, ".")?;
    let source = fixture.location_root.join("source");
    fs::write(&source, "preserved")?;

    let removed = fixture.control.location_remove(
        fixture.location_id,
        LocationRevision::INITIAL,
        timestamp(3)?,
    )?;
    assert_eq!(removed.state(), LocationState::Disabled);
    assert_eq!(fs::read_to_string(&source)?, "preserved");
    assert!(
        fixture
            .location_root
            .join(".heterarchy-forge/state.sqlite3")
            .is_file()
    );

    let stale = fixture.control.location_remove(
        fixture.location_id,
        LocationRevision::INITIAL,
        timestamp(4)?,
    );
    assert_eq!(
        stale.err().map(|error| error.code()),
        Some(ControlErrorCode::LocationRevisionConflict)
    );
    let repeated =
        fixture
            .control
            .location_remove(fixture.location_id, removed.revision(), timestamp(4)?)?;
    assert_eq!(repeated, removed);
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}

#[test]
fn worker_serves_until_joined_shutdown() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture("worker")?;
    let (client, mut worker) = ForgeControlWorker::start(fixture.control)?;
    assert_eq!(client.location_list()?.len(), 1);
    worker.shutdown()?;
    assert!(matches!(
        client.location_list(),
        Err(ControlClientError::WorkerShuttingDown)
    ));
    fs::remove_dir_all(fixture.root)?;
    Ok(())
}
