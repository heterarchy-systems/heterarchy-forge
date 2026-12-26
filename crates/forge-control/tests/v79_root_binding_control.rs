//! Registration over databases written by earlier releases.

use std::fs;
use std::path::PathBuf;

use forge_control::{
    ControlErrorCode, ForgeControl, RegisterLocationRequest, WorkspaceLocator,
    WorkspaceRegistrationOutcome, WorkspaceRegistrationRequest,
};
use forge_domain::{
    LocationId, LocationRevision, RegisteredWorkspace, TimestampMillis, WorkspaceId,
};
use forge_persistence::GlobalRegistry;
use rusqlite::Connection;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
    control: ForgeControl,
    locator: WorkspaceLocator,
    workspace: RegisteredWorkspace,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.root);
    }
}

fn request(
    control: &ForgeControl,
    locator: &WorkspaceLocator,
) -> TestResult<WorkspaceRegistrationRequest> {
    let probe = control.probe_workspace_registration(locator)?;
    Ok(WorkspaceRegistrationRequest::new(
        locator.clone(),
        WorkspaceId::from_uuid(Uuid::now_v7()),
        probe.root_fingerprint,
        TimestampMillis::new(20)?,
    )?)
}

/// One registered project whose database then gets `sql` applied.
fn fixture(sql: &str) -> TestResult<Fixture> {
    let root = std::env::temp_dir().join(format!("forge-control-v79-{}", Uuid::now_v7()));
    fs::create_dir_all(root.join("location/project"))?;
    let mut control = ForgeControl::new(GlobalRegistry::open(root.join("registry.sqlite3"))?);
    let id = LocationId::from_uuid(Uuid::now_v7());
    control.register_location(RegisterLocationRequest {
        id,
        name: "earlier release".to_owned(),
        selected_path: root.join("location"),
        observed_at: TimestampMillis::new(10)?,
    })?;
    let locator = WorkspaceLocator::new(id, LocationRevision::INITIAL, "project")?;
    let request = request(&control, &locator)?;
    let WorkspaceRegistrationOutcome::Confirmed(workspace) =
        control.register_workspace(&request)?
    else {
        return Err("first registration was not confirmed".into());
    };
    let fixture = Fixture {
        root,
        control,
        locator,
        workspace,
    };
    Connection::open(fixture.database())?.execute_batch(sql)?;
    Ok(fixture)
}

impl Fixture {
    fn database(&self) -> PathBuf {
        self.root
            .join("location/project/.heterarchy-forge/state.sqlite3")
    }
}

#[test]
fn registering_again_over_a_version_79_database_confirms_it_unchanged() -> TestResult {
    let mut fixture = fixture(
        "CREATE TABLE activities (id INTEGER);
         INSERT INTO activities VALUES (1);
         PRAGMA user_version = 79;",
    )?;
    let before = fs::read(fixture.database())?;

    let request = request(&fixture.control, &fixture.locator)?;
    assert_eq!(
        fixture.control.register_workspace(&request)?,
        WorkspaceRegistrationOutcome::Confirmed(fixture.workspace.clone())
    );
    let scope = fixture.control.resolve_workspace(
        fixture.locator.location_id(),
        LocationRevision::INITIAL,
        &fixture.locator,
    )?;
    assert_eq!(scope.workspace_id(), fixture.workspace.id());
    assert_eq!(fs::read(fixture.database())?, before);
    Ok(())
}

#[test]
fn version_78_database_is_reported_as_an_outdated_schema() -> TestResult {
    let mut fixture = fixture("PRAGMA user_version = 78;")?;
    let before = fs::read(fixture.database())?;
    let request = WorkspaceRegistrationRequest::new(
        fixture.locator.clone(),
        fixture.workspace.id(),
        fixture.workspace.root_fingerprint(),
        TimestampMillis::new(20)?,
    )?;
    let probe = fixture
        .control
        .probe_workspace_registration(&fixture.locator);
    let registration = fixture.control.register_workspace(&request);
    for error in [probe.err(), registration.err()] {
        let error = error.ok_or("a version 78 database was accepted")?;
        assert_eq!(error.code(), ControlErrorCode::WorkspaceSchemaOutdated);
    }
    assert_eq!(fs::read(fixture.database())?, before);
    Ok(())
}
