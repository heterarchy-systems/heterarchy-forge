use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

use forge_domain::{
    EstablishWorkspace, LocationId, TimestampMillis, WorkspaceId, WorkspaceRevision, WorkspaceRoot,
    WorkspaceRootFingerprint,
};
use forge_workspace::WorkspaceStateLayout;
use rusqlite::{Connection, params};
use uuid::Uuid;

use super::schema::WORKSPACE_APPLICATION_ID;
use super::{WorkspaceStore, WorkspaceStoreError, sidecar_path};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> TestResult<Self> {
        let path = std::env::temp_dir().join(format!("forge-workspace-store-{}", Uuid::now_v7()));
        fs::create_dir(&path)?;
        Ok(Self(fs::canonicalize(path)?))
    }

    fn directory(&self, name: &str) -> TestResult<PathBuf> {
        let path = self.0.join(name);
        fs::create_dir(&path)?;
        Ok(path)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

fn command(
    layout: &WorkspaceStateLayout,
    workspace: u128,
    location: u128,
) -> TestResult<EstablishWorkspace> {
    Ok(EstablishWorkspace::new(
        WorkspaceId::from_uuid(Uuid::from_u128(workspace)),
        LocationId::from_uuid(Uuid::from_u128(location)),
        WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
        layout.root_fingerprint()?,
        TimestampMillis::new(10)?,
    ))
}

fn registered(root: &Path) -> TestResult<(WorkspaceStateLayout, WorkspaceStore)> {
    let layout = WorkspaceStateLayout::initialize(root)?;
    let store = WorkspaceStore::open(&layout, &command(&layout, 1, 2)?)?;
    Ok((layout, store))
}

fn inspect(root: &Path) -> TestResult<Result<WorkspaceId, WorkspaceStoreError>> {
    let layout = WorkspaceStateLayout::inspect_existing(root)?.ok_or("state root is missing")?;
    Ok(
        WorkspaceStore::inspect_existing_identity_live_read_only(&layout)
            .map(|workspace| workspace.id()),
    )
}

#[test]
fn renamed_root_keeps_its_identity_and_advances_the_revision() -> TestResult {
    let temp = TempRoot::new()?;
    let old = temp.directory("old")?;
    drop(registered(&old)?);
    let new = temp.0.join("new");
    fs::rename(&old, &new)?;

    assert!(matches!(
        inspect(&new)?,
        Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
    ));
    let layout = WorkspaceStateLayout::initialize(&new)?;
    let workspace = WorkspaceStore::open(&layout, &command(&layout, 99, 2)?)?.workspace()?;
    assert_eq!(workspace.id().into_uuid().as_u128(), 1);
    assert_eq!(workspace.root().as_path(), new);
    assert_eq!(workspace.revision(), WorkspaceRevision::new(2)?);
    Ok(())
}

#[test]
fn binding_conflicts_do_not_mutate() -> TestResult {
    let temp = TempRoot::new()?;
    let (layout, store) = registered(&temp.directory("first")?)?;
    let before = store.workspace()?;
    drop(store);

    let first = command(&layout, 1, 2)?;
    let forged = EstablishWorkspace::new(
        first.id(),
        first.location_id(),
        first.root().clone(),
        WorkspaceRootFingerprint::from_bytes([9; 16]),
        first.observed_at(),
    );
    assert!(matches!(
        WorkspaceStore::open(&layout, &forged),
        Err(WorkspaceStoreError::LayoutFingerprintMismatch { .. })
    ));
    assert!(matches!(
        WorkspaceStore::open(&layout, &command(&layout, 1, 999)?),
        Err(WorkspaceStoreError::LocationBindingConflict { .. })
    ));
    let other = WorkspaceStateLayout::initialize(temp.directory("other")?)?;
    assert!(matches!(
        WorkspaceStore::open(&layout, &command(&other, 1, 2)?),
        Err(WorkspaceStoreError::LayoutRootMismatch { .. })
    ));
    assert_eq!(WorkspaceStore::open(&layout, &first)?.workspace()?, before);
    Ok(())
}

#[test]
fn copied_state_directory_is_refused() -> TestResult {
    let temp = TempRoot::new()?;
    let (layout, store) = registered(&temp.directory("original")?)?;
    drop(store);
    let copy = WorkspaceStateLayout::initialize(temp.directory("copy")?)?;
    fs::copy(layout.database_path(), copy.database_path())?;

    assert!(matches!(
        inspect(copy.workspace_root())?,
        Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
    ));
    assert!(matches!(
        WorkspaceStore::open(&copy, &command(&copy, 1, 2)?),
        Err(WorkspaceStoreError::WorkspaceRootBindingConflict { .. })
    ));
    Ok(())
}

#[test]
fn unowned_foreign_and_newer_databases_are_refused() -> TestResult {
    for (application_id, version) in [(0, 0), (1, 80), (WORKSPACE_APPLICATION_ID, 81)] {
        let temp = TempRoot::new()?;
        let layout = WorkspaceStateLayout::initialize(temp.directory("root")?)?;
        let connection = Connection::open(layout.database_path())?;
        connection.execute_batch("CREATE TABLE unrelated(value TEXT)")?;
        connection.pragma_update(None, "application_id", application_id)?;
        connection.pragma_update(None, "user_version", version)?;
        drop(connection);
        let before = fs::read(layout.database_path())?;

        let error = WorkspaceStore::open(&layout, &command(&layout, 1, 2)?)
            .err()
            .ok_or("a foreign database was accepted")?;
        assert!(match application_id {
            0 => matches!(error, WorkspaceStoreError::UnownedDatabase),
            1 => matches!(error, WorkspaceStoreError::DatabaseOwnershipMismatch { .. }),
            _ => matches!(
                error,
                WorkspaceStoreError::UnsupportedSchemaVersion { actual: 81, .. }
            ),
        });
        assert_eq!(fs::read(layout.database_path())?, before);
    }
    Ok(())
}

#[test]
fn read_only_inspection_never_creates_a_database() -> TestResult {
    let temp = TempRoot::new()?;
    let layout = WorkspaceStateLayout::initialize(temp.directory("root")?)?;
    assert!(matches!(
        inspect(layout.workspace_root())?,
        Err(WorkspaceStoreError::MissingDatabase(_))
    ));
    assert!(!layout.database_path().exists());
    fs::write(layout.database_path(), [])?;
    assert!(matches!(
        inspect(layout.workspace_root())?,
        Err(WorkspaceStoreError::FreshDatabase)
    ));
    assert!(fs::read(layout.database_path())?.is_empty());
    Ok(())
}

#[test]
fn database_and_sidecars_must_be_singly_linked_regular_files() -> TestResult {
    for suffix in ["", "-wal"] {
        for case in ["symlink", "directory", "hardlink"] {
            let temp = TempRoot::new()?;
            let (layout, store) = registered(&temp.directory("root")?)?;
            drop(store);
            let path = sidecar_path(&layout.database_path(), suffix);
            let target = temp.0.join("target");
            fs::write(&target, b"not a database")?;
            match fs::remove_file(&path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
            match case {
                "symlink" => symlink(&target, &path)?,
                "directory" => fs::create_dir(&path)?,
                _ => fs::hard_link(&target, &path)?,
            }
            let error = WorkspaceStore::open(&layout, &command(&layout, 1, 2)?)
                .err()
                .ok_or("an unsafe path was accepted")?;
            assert!(
                match &error {
                    WorkspaceStoreError::DatabasePathSymlink(found) =>
                        case == "symlink" && *found == path,
                    WorkspaceStoreError::DatabasePathNotRegular(found) =>
                        case == "directory" && *found == path,
                    WorkspaceStoreError::DatabasePathHardlink {
                        path: found,
                        links: 2,
                    } => case == "hardlink" && *found == path,
                    _ => false,
                },
                "{case} at {suffix:?}: {error:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn incomplete_sidecars_are_refused() -> TestResult {
    let temp = TempRoot::new()?;
    let (layout, store) = registered(&temp.directory("root")?)?;
    drop(store);
    let wal = sidecar_path(&layout.database_path(), "-wal");
    fs::write(&wal, [])?;
    assert!(matches!(
        inspect(layout.workspace_root())?,
        Err(WorkspaceStoreError::DatabaseSidecarPairMismatch { .. })
    ));
    fs::remove_file(layout.database_path())?;
    assert!(matches!(
        WorkspaceStore::open(&layout, &command(&layout, 1, 2)?),
        Err(WorkspaceStoreError::DatabaseSidecarWithoutMain(path)) if path == wal
    ));
    assert!(!layout.database_path().exists());
    Ok(())
}

#[test]
fn open_store_rejects_replaced_paths() -> TestResult {
    let temp = TempRoot::new()?;
    let root = temp.directory("root")?;
    let (layout, store) = registered(&root)?;
    let state_root = layout.state_root();
    let aside = temp.0.join("aside");

    fs::rename(state_root, &aside)?;
    symlink(&aside, state_root)?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::StateRootSymlink(_))
    ));
    fs::remove_file(state_root)?;
    fs::create_dir(state_root)?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::StateRootChanged(_))
    ));
    fs::remove_dir(state_root)?;
    fs::rename(&aside, state_root)?;
    store.workspace()?;

    let replacement = temp.0.join("replacement.sqlite3");
    fs::copy(layout.database_path(), &replacement)?;
    fs::rename(&replacement, layout.database_path())?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::DatabasePathChanged(path)) if path == layout.database_path()
    ));

    fs::rename(&root, &aside)?;
    fs::create_dir(&root)?;
    fs::rename(aside.join(".heterarchy-forge"), state_root)?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::WorkspaceRootFingerprintChanged { .. })
    ));
    Ok(())
}

#[test]
fn malformed_rows_are_refused_and_native_path_bytes_survive() -> TestResult {
    let temp = TempRoot::new()?;
    let (layout, store) = registered(&temp.directory("root")?)?;
    let connection = Connection::open(layout.database_path())?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.pragma_update(None, "foreign_keys", false)?;

    let native = std::ffi::OsString::from_vec(b"/tmp/native-\xff".to_vec());
    let set_root = "UPDATE workspace SET root_path = ?1";
    connection.execute(set_root, params![native.as_bytes()])?;
    assert_eq!(store.workspace()?.root().as_path().as_os_str(), native);
    connection.execute(set_root, params![vec![b'x'; 4_097]])?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::PersistedFieldTooLarge {
            field: "root_path",
            ..
        })
    ));
    connection.execute(set_root, params![native.as_bytes()])?;

    for column in ["root_fingerprint", "location_id", "workspace_id"] {
        connection.execute(&format!("UPDATE workspace SET {column} = zeroblob(15)"), [])?;
        assert!(matches!(
            store.workspace(),
            Err(WorkspaceStoreError::PersistedFieldLengthInvalid { field, actual: 15, expected: 16 })
                if field == column
        ));
    }
    Ok(())
}

#[test]
fn live_inspection_survives_concurrent_wal_writes() -> TestResult {
    let temp = TempRoot::new()?;
    let (layout, store) = registered(&temp.directory("root")?)?;
    drop(store);
    let database = layout.database_path();
    let (opened, ready) = mpsc::channel();
    let writer = thread::spawn(move || -> rusqlite::Result<()> {
        let connection = Connection::open(database)?;
        connection.busy_timeout(super::schema::BUSY_TIMEOUT)?;
        for time in 11..43 {
            connection.execute("UPDATE workspace SET updated_at_ms = ?1", params![time])?;
            // The receiver only needs the first message.
            let _ignored = opened.send(());
        }
        Ok(())
    });
    // A failed writer closes the channel; its own error is reported below.
    let _ignored = ready.recv();
    for _ in 0..32 {
        assert_eq!(inspect(layout.workspace_root())??.into_uuid().as_u128(), 1);
    }
    writer.join().map_err(|_| "the writer panicked")??;
    Ok(())
}
