//! Which Workspace databases are accepted, and what stays untouched in them.

use std::fs;
use std::path::PathBuf;

use forge_domain::{
    EstablishWorkspace, LocationId, RegisteredWorkspace, TimestampMillis, WorkspaceId,
    WorkspaceRoot,
};
use forge_persistence::{WorkspaceStore, WorkspaceStoreError};
use forge_workspace::{WorkspaceStateExclusiveGate, WorkspaceStateLayout};
use rusqlite::Connection;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Turns a fresh database into the version 79 shape: the same two tables plus
/// tables of removed features, here with a Writer Lease that nobody can release.
const MAKE_VERSION_79: &str = "CREATE TABLE writer_leases (id INTEGER PRIMARY KEY, state INTEGER);
     CREATE INDEX writer_leases_state ON writer_leases(state);
     INSERT INTO writer_leases VALUES (1, 0);
     PRAGMA user_version = 79;";

struct Project {
    temp: PathBuf,
    layout: WorkspaceStateLayout,
}

impl Project {
    fn new() -> TestResult<Self> {
        let temp = std::env::temp_dir().join(format!("forge-workspace-schema-{}", Uuid::now_v7()));
        fs::create_dir_all(temp.join("project"))?;
        let temp = fs::canonicalize(temp)?;
        let layout = WorkspaceStateLayout::initialize(temp.join("project"))?;
        Ok(Self { temp, layout })
    }

    fn register(&self) -> TestResult<Result<RegisteredWorkspace, WorkspaceStoreError>> {
        let command = EstablishWorkspace::new(
            WorkspaceId::from_uuid(Uuid::now_v7()),
            LocationId::from_uuid(Uuid::from_u128(7)),
            WorkspaceRoot::from_canonical(self.layout.workspace_root().to_path_buf())?,
            self.layout.root_fingerprint()?,
            TimestampMillis::new(10)?,
        );
        Ok(WorkspaceStore::open(&self.layout, &command).and_then(|store| store.workspace()))
    }

    fn inspect(&self) -> TestResult<Result<RegisteredWorkspace, WorkspaceStoreError>> {
        let layout = WorkspaceStateLayout::inspect_existing(self.layout.workspace_root())?
            .ok_or("state root is missing")?;
        Ok(WorkspaceStore::inspect_existing_identity_live_read_only(
            &layout,
        ))
    }

    fn execute(&self, sql: &str) -> TestResult {
        Ok(Connection::open(self.layout.database_path())?.execute_batch(sql)?)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.temp);
    }
}

fn version_and_schema(project: &Project) -> TestResult<(i64, Vec<String>)> {
    let connection = Connection::open(project.layout.database_path())?;
    let version = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let mut statement = connection
        .prepare("SELECT name || ':' || sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY 1")?;
    let schema = statement
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    Ok((version, schema))
}

fn lease(project: &Project) -> TestResult<(i64, i64)> {
    Ok(Connection::open(project.layout.database_path())?.query_row(
        "SELECT id, state FROM writer_leases",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

#[test]
fn fresh_database_has_only_the_two_registration_tables() -> TestResult {
    let project = Project::new()?;
    let workspace = project.register()??;
    assert_eq!(project.inspect()??, workspace);
    let (version, schema) = version_and_schema(&project)?;
    assert_eq!(version, 80);
    let names = schema.iter().filter_map(|entry| entry.split(':').next());
    assert_eq!(
        names.collect::<Vec<_>>(),
        ["workspace", "workspace_root_binding"]
    );
    Ok(())
}

#[test]
fn version_79_database_reopens_without_any_change() -> TestResult {
    let project = Project::new()?;
    let workspace = project.register()??;
    project.execute(MAKE_VERSION_79)?;
    let before = version_and_schema(&project)?;
    let bytes = fs::read(project.layout.database_path())?;

    assert_eq!(project.inspect()??, workspace);
    assert_eq!(project.register()??, workspace);

    assert_eq!(fs::read(project.layout.database_path())?, bytes);
    assert_eq!(version_and_schema(&project)?, before);
    assert_eq!(before.0, 79);
    assert_eq!(lease(&project)?, (1, 0));
    Ok(())
}

#[test]
fn version_78_database_is_refused_unchanged() -> TestResult {
    let project = Project::new()?;
    let _workspace = project.register()??;
    project.execute("PRAGMA user_version = 78")?;
    let bytes = fs::read(project.layout.database_path())?;
    for result in [project.inspect()?, project.register()?] {
        assert!(matches!(
            result,
            Err(WorkspaceStoreError::UnsupportedSchemaVersion { actual: 78, .. })
        ));
    }
    assert_eq!(fs::read(project.layout.database_path())?, bytes);
    Ok(())
}

#[test]
fn altered_registration_table_is_refused() -> TestResult {
    for version in [79, 80] {
        for table in ["workspace", "workspace_root_binding"] {
            let project = Project::new()?;
            let _workspace = project.register()??;
            project.execute(&format!(
                "ALTER TABLE {table} ADD COLUMN extra INTEGER; PRAGMA user_version = {version};"
            ))?;
            for result in [project.inspect()?, project.register()?] {
                assert!(matches!(
                    result,
                    Err(WorkspaceStoreError::DamagedSchema { .. })
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn tampered_root_binding_is_refused() -> TestResult {
    for tamper in [
        "DELETE FROM workspace_root_binding",
        "UPDATE workspace_root_binding SET root_inode_le = zeroblob(8)",
        "UPDATE workspace_root_binding SET volume_identity = randomblob(length(volume_identity))",
        "PRAGMA ignore_check_constraints = ON;
         UPDATE workspace_root_binding SET fingerprint_version = 1",
    ] {
        let project = Project::new()?;
        let _workspace = project.register()??;
        project.execute(tamper)?;
        for result in [project.inspect()?, project.register()?] {
            assert!(
                matches!(result, Err(WorkspaceStoreError::DamagedSchema { .. })),
                "{tamper}: {result:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn relocation_rebinds_both_versions_and_leaves_other_tables_alone() -> TestResult {
    for make_version_79 in [false, true] {
        let project = Project::new()?;
        let workspace = project.register()??;
        if make_version_79 {
            project.execute(MAKE_VERSION_79)?;
        }
        let before = version_and_schema(&project)?;
        let destination = project.temp.join("moved");
        fs::rename(project.layout.workspace_root(), &destination)?;
        let layout =
            WorkspaceStateLayout::inspect_existing(&destination)?.ok_or("moved state missing")?;
        let gate = WorkspaceStateExclusiveGate::acquire(&destination, layout.root_fingerprint()?)?;
        assert_eq!(
            WorkspaceStore::inspect_relocation_under_exclusive(&layout, &gate)?,
            workspace
        );
        let moved = WorkspaceStore::relocate_root_under_exclusive(
            &layout,
            &gate,
            &workspace,
            TimestampMillis::new(20)?,
        )?;
        assert_eq!(moved.id(), workspace.id());
        assert_eq!(moved.root().as_path(), destination);
        assert_eq!(moved.revision().get(), 2);
        drop(gate);

        let project = Project {
            layout: WorkspaceStateLayout::initialize(&destination)?,
            temp: project.temp.clone(),
        };
        assert_eq!(project.inspect()??, moved);
        assert_eq!(version_and_schema(&project)?, before);
        if make_version_79 {
            assert_eq!(lease(&project)?, (1, 0));
        }
    }
    Ok(())
}
