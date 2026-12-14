use std::fs;
use std::path::{Path, PathBuf};

use forge_domain::{
    ActivityId, CreateActivity, EstablishWorkspace, LocationId, RegisteredWorkspace,
    TimestampMillis, WorkspaceId, WorkspaceRevision, WorkspaceRoot, WorkspaceRootFingerprint,
};
use forge_persistence::{CURRENT_WORKSPACE_SCHEMA_VERSION, WorkspaceStore, WorkspaceStoreError};
use forge_workspace::{
    ExistingWorkspaceStateLayout, ObservedRootBinding, VolumeIdentityKind,
    WorkspaceStateExclusiveGate, WorkspaceStateLayout,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type SqliteBytesSnapshot = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> TestResult<Self> {
        let path = std::env::temp_dir().join(format!(
            "heterarchy-forge-v79-{label}-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(fs::canonicalize(&path)?))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct StoredRootBindingRow {
    singleton: i64,
    workspace_id: Vec<u8>,
    fingerprint_version: i64,
    volume_identity_kind: i64,
    volume_identity: Vec<u8>,
    root_inode_le: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
enum BindingTamper {
    DeleteRow,
    MutateVolumeIdentity,
    MutateRootInode,
    InvalidFingerprintVersion,
}

fn ts(value: i64) -> TestResult<TimestampMillis> {
    Ok(TimestampMillis::new(value)?)
}

fn sqlite_bytes_snapshot(db_path: &Path) -> TestResult<SqliteBytesSnapshot> {
    let main = fs::read(db_path)?;
    let wal_path = sidecar_path(db_path, "-wal");
    let shm_path = sidecar_path(db_path, "-shm");
    let wal = wal_path.exists().then(|| fs::read(&wal_path)).transpose()?;
    let shm = shm_path.exists().then(|| fs::read(&shm_path)).transpose()?;
    Ok((main, wal, shm))
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut raw = db_path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

fn open_read_only_connection(db_path: &Path) -> TestResult<Connection> {
    Ok(Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

fn close_connection(connection: Connection) -> TestResult {
    connection.close().map_err(|(_, error)| error)?;
    Ok(())
}

fn query_user_version(connection: &Connection) -> TestResult<i64> {
    Ok(connection.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

fn query_table_exists(connection: &Connection, table: &str) -> TestResult<bool> {
    let exists: i64 = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        params![table],
        |row| row.get(0),
    )?;
    Ok(exists == 1)
}

fn assert_foreign_key_check_clean(connection: &Connection) -> TestResult {
    let mut statement = connection.prepare("PRAGMA foreign_key_check")?;
    let mut rows = statement.query([])?;
    assert!(
        rows.next()?.is_none(),
        "PRAGMA foreign_key_check reported foreign-key violations"
    );
    Ok(())
}

fn read_root_binding_row(connection: &Connection) -> TestResult<Option<StoredRootBindingRow>> {
    let row = connection
        .query_row(
            "SELECT singleton, workspace_id, fingerprint_version,
                    volume_identity_kind, volume_identity, root_inode_le
             FROM workspace_root_binding
             WHERE singleton = 1",
            [],
            |row| {
                Ok(StoredRootBindingRow {
                    singleton: row.get(0)?,
                    workspace_id: row.get(1)?,
                    fingerprint_version: row.get(2)?,
                    volume_identity_kind: row.get(3)?,
                    volume_identity: row.get(4)?,
                    root_inode_le: row.get(5)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

fn assert_binding_row_matches(
    row: &StoredRootBindingRow,
    workspace_id: WorkspaceId,
    observed: &ObservedRootBinding,
) {
    assert_eq!(row.singleton, 1);
    assert_eq!(
        row.workspace_id.as_slice(),
        workspace_id.into_uuid().as_bytes()
    );
    assert_eq!(row.fingerprint_version, 2);
    assert_eq!(row.volume_identity_kind, observed.volume().kind().as_i64());
    assert_eq!(row.volume_identity, observed.volume().to_stored_bytes());
    assert_eq!(
        row.root_inode_le.as_slice(),
        &observed.inode().to_le_bytes()
    );

    #[cfg(target_os = "macos")]
    {
        assert_eq!(
            row.volume_identity_kind,
            VolumeIdentityKind::VolumeUuid.as_i64()
        );
        assert_eq!(row.volume_identity.len(), 16);
        assert_ne!(row.volume_identity.as_slice(), [0_u8; 16].as_slice());
    }
    #[cfg(not(target_os = "macos"))]
    {
        assert!(VolumeIdentityKind::from_i64(row.volume_identity_kind).is_some());
    }
}

fn create_v79_workspace(
    workspace_root: &Path,
    seed: u128,
) -> TestResult<(
    WorkspaceStateLayout,
    ObservedRootBinding,
    RegisteredWorkspace,
)> {
    fs::create_dir_all(workspace_root)?;
    let layout = WorkspaceStateLayout::initialize(workspace_root)?;
    let observed = layout.root_binding()?;
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(seed));
    let location_id = LocationId::from_uuid(Uuid::from_u128(seed + 1));
    let establish = EstablishWorkspace::new(
        workspace_id,
        location_id,
        WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
        observed.stable_fingerprint(),
        ts(100)?,
    );
    let store = WorkspaceStore::open(&layout, &establish)?;
    let registered = store.workspace()?;
    drop(store);
    Ok((layout, observed, registered))
}

fn inspect_existing_layout(workspace_root: &Path) -> TestResult<ExistingWorkspaceStateLayout> {
    WorkspaceStateLayout::inspect_existing(workspace_root)?
        .ok_or_else(|| "expected initialized workspace state layout".into())
}

fn downgrade_to_v78(
    db_path: &Path,
    stored_fingerprint: WorkspaceRootFingerprint,
    drop_binding_table: bool,
) -> TestResult {
    let connection = Connection::open(db_path)?;
    if drop_binding_table {
        connection.execute_batch("DROP TABLE workspace_root_binding;")?;
    }
    let updated = connection.execute(
        "UPDATE workspace SET root_fingerprint = ?1 WHERE singleton = 1",
        params![stored_fingerprint.into_bytes().as_slice()],
    )?;
    assert_eq!(updated, 1, "expected singleton workspace row to be updated");
    connection.pragma_update(None, "user_version", 78_i64)?;
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    close_connection(connection)
}

fn flip_fingerprint(fingerprint: WorkspaceRootFingerprint) -> WorkspaceRootFingerprint {
    let mut bytes = fingerprint.into_bytes();
    bytes[0] ^= 0x5A;
    if bytes == [0_u8; 16] {
        bytes[1] = 0x01;
    }
    WorkspaceRootFingerprint::from_bytes(bytes)
}

fn copy_dir_recursive(source: &Path, destination: &Path) -> TestResult {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = destination.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn apply_binding_tamper(db_path: &Path, tamper: BindingTamper) -> TestResult {
    let connection = Connection::open(db_path)?;
    match tamper {
        BindingTamper::DeleteRow => {
            let deleted =
                connection.execute("DELETE FROM workspace_root_binding WHERE singleton = 1", [])?;
            assert_eq!(deleted, 1);
        }
        BindingTamper::MutateVolumeIdentity => {
            let mut row =
                read_root_binding_row(&connection)?.ok_or("missing workspace_root_binding row")?;
            row.volume_identity[0] ^= 0x01;
            if row.volume_identity.iter().all(|&byte| byte == 0) {
                row.volume_identity[0] = 0x02;
            }
            let updated = connection.execute(
                "UPDATE workspace_root_binding SET volume_identity = ?1 WHERE singleton = 1",
                params![row.volume_identity.as_slice()],
            )?;
            assert_eq!(updated, 1);
        }
        BindingTamper::MutateRootInode => {
            let mut row =
                read_root_binding_row(&connection)?.ok_or("missing workspace_root_binding row")?;
            row.root_inode_le[0] ^= 0x01;
            let updated = connection.execute(
                "UPDATE workspace_root_binding SET root_inode_le = ?1 WHERE singleton = 1",
                params![row.root_inode_le.as_slice()],
            )?;
            assert_eq!(updated, 1);
        }
        BindingTamper::InvalidFingerprintVersion => {
            connection.pragma_update(None, "ignore_check_constraints", true)?;
            let updated = connection.execute(
                "UPDATE workspace_root_binding SET fingerprint_version = 1 WHERE singleton = 1",
                [],
            )?;
            connection.pragma_update(None, "ignore_check_constraints", false)?;
            assert_eq!(updated, 1);
        }
    }
    close_connection(connection)
}

fn assert_all_tampered_paths_fail_damaged_schema(tamper: BindingTamper) -> TestResult {
    let temp = TempRoot::new("tamper")?;
    let ws_root = temp.path().join("workspace");
    let (layout, _observed, _registered) = create_v79_workspace(&ws_root, 0x79_0400)?;
    let existing = inspect_existing_layout(&ws_root)?;

    let live_store = WorkspaceStore::open_existing(&existing)?;
    apply_binding_tamper(&layout.database_path(), tamper)?;
    let health_result = live_store.health();
    assert!(
        matches!(
            health_result,
            Err(WorkspaceStoreError::DamagedSchema { .. })
        ),
        "expected DamagedSchema from live health() for {tamper:?}, got {health_result:?}"
    );
    drop(live_store);

    let open_result = WorkspaceStore::open_existing(&existing);
    assert!(
        matches!(open_result, Err(WorkspaceStoreError::DamagedSchema { .. })),
        "expected DamagedSchema from open_existing for {tamper:?}, got {open_result:?}"
    );

    let ro_result = WorkspaceStore::inspect_existing_read_only(&existing);
    assert!(
        matches!(ro_result, Err(WorkspaceStoreError::DamagedSchema { .. })),
        "expected DamagedSchema from inspect_existing_read_only for {tamper:?}, got {ro_result:?}"
    );

    let live_ro_result = WorkspaceStore::inspect_existing_identity_live_read_only(&existing);
    assert!(
        matches!(
            live_ro_result,
            Err(WorkspaceStoreError::DamagedSchema { .. })
        ),
        "expected DamagedSchema from inspect_existing_identity_live_read_only for {tamper:?}, got {live_ro_result:?}"
    );

    let doctor_result = WorkspaceStore::doctor_existing_read_only(&existing);
    assert!(
        matches!(
            doctor_result,
            Err(WorkspaceStoreError::DamagedSchema { .. })
        ),
        "expected DamagedSchema from doctor_existing_read_only for {tamper:?}, got {doctor_result:?}"
    );
    Ok(())
}

#[test]
fn fresh_v79_workspace_persists_stable_root_binding() -> TestResult {
    let temp = TempRoot::new("fresh")?;
    let ws_root = temp.path().join("workspace");
    let (layout, observed, registered) = create_v79_workspace(&ws_root, 0x79_0100)?;

    assert_eq!(CURRENT_WORKSPACE_SCHEMA_VERSION, 79);
    assert_eq!(registered.root_fingerprint(), observed.stable_fingerprint());
    assert_ne!(observed.stable_fingerprint(), observed.legacy_fingerprint());

    let existing = inspect_existing_layout(&ws_root)?;
    let store = WorkspaceStore::open_existing(&existing)?;
    let health = store.health()?;
    assert_eq!(health.schema_version(), 79);
    assert!(health.foreign_keys_enabled());
    assert!(health.synchronous_full());
    drop(store);

    let connection = open_read_only_connection(&layout.database_path())?;
    assert_eq!(query_user_version(&connection)?, 79);
    let binding_row =
        read_root_binding_row(&connection)?.ok_or("missing workspace_root_binding row")?;
    assert_binding_row_matches(&binding_row, registered.id(), &observed);
    assert_foreign_key_check_clean(&connection)?;
    close_connection(connection)
}

#[test]
fn authentic_v78_workspace_passes_read_only_without_mutation_and_upgrades_to_v79() -> TestResult {
    let temp = TempRoot::new("v78-upgrade")?;
    let ws_root = temp.path().join("workspace");
    let (layout, observed, original_ws) = create_v79_workspace(&ws_root, 0x79_0200)?;

    let activity_id = ActivityId::from_uuid(Uuid::from_u128(0x79_0299));
    let mut initial_store = WorkspaceStore::open_existing(&inspect_existing_layout(&ws_root)?)?;
    let original_activity = initial_store.create_activity(&CreateActivity::new(
        activity_id,
        original_ws.id(),
        original_ws.revision(),
        ts(110)?,
    ))?;
    drop(initial_store);

    let db_path = layout.database_path();
    downgrade_to_v78(&db_path, observed.legacy_fingerprint(), true)?;

    let existing = inspect_existing_layout(&ws_root)?;
    let before_ro = sqlite_bytes_snapshot(&db_path)?;
    assert!(before_ro.1.is_none() && before_ro.2.is_none());

    let ro_immutable = WorkspaceStore::inspect_existing_read_only(&existing)?;
    let ro_identity = WorkspaceStore::inspect_existing_identity_read_only(&existing)?;
    let ro_live = WorkspaceStore::inspect_existing_identity_live_read_only(&existing)?;
    let doctor_v78 = WorkspaceStore::doctor_existing_read_only(&existing)?;

    for inspected in [&ro_immutable, &ro_identity, &ro_live] {
        assert_eq!(inspected.id(), original_ws.id());
        assert_eq!(inspected.location_id(), original_ws.location_id());
        assert_eq!(inspected.revision(), original_ws.revision());
        assert_eq!(inspected.root_fingerprint(), observed.legacy_fingerprint());
    }
    assert_eq!(doctor_v78.schema_version(), 78);
    assert!(doctor_v78.is_healthy());
    assert_eq!(doctor_v78.workspace_id(), original_ws.id());
    assert_eq!(doctor_v78.location_id(), original_ws.location_id());
    assert_eq!(doctor_v78.workspace_revision(), original_ws.revision());
    assert_eq!(
        sqlite_bytes_snapshot(&db_path)?,
        before_ro,
        "read-only inspection of unmigrated v78 workspace must not mutate SQLite files"
    );

    let upgraded_store = WorkspaceStore::open_existing(&existing)?;
    let health = upgraded_store.health()?;
    assert_eq!(health.schema_version(), 79);
    assert!(health.foreign_keys_enabled());
    assert!(health.synchronous_full());

    let upgraded_ws = upgraded_store.workspace()?;
    assert_eq!(upgraded_ws.id(), original_ws.id());
    assert_eq!(upgraded_ws.location_id(), original_ws.location_id());
    assert_eq!(upgraded_ws.revision(), original_ws.revision());
    assert_eq!(upgraded_ws.root(), original_ws.root());
    assert_eq!(
        upgraded_ws.root_fingerprint(),
        observed.stable_fingerprint()
    );
    assert_eq!(
        upgraded_store.get_activity(activity_id)?,
        Some(original_activity)
    );
    drop(upgraded_store);

    let connection = open_read_only_connection(&db_path)?;
    assert_eq!(query_user_version(&connection)?, 79);
    let binding_row =
        read_root_binding_row(&connection)?.ok_or("missing migrated workspace_root_binding row")?;
    assert_binding_row_matches(&binding_row, original_ws.id(), &observed);
    assert_foreign_key_check_clean(&connection)?;
    close_connection(connection)?;

    let doctor_v79 = WorkspaceStore::doctor_existing_read_only(&existing)?;
    assert_eq!(doctor_v79.schema_version(), 79);
    assert!(doctor_v79.is_healthy());
    Ok(())
}

#[test]
fn v78_migration_rejects_mismatched_legacy_fingerprint_without_mutating_db() -> TestResult {
    let temp = TempRoot::new("v78-mismatch")?;
    let ws_root = temp.path().join("workspace");
    let (layout, observed, _registered) = create_v79_workspace(&ws_root, 0x79_0300)?;
    let db_path = layout.database_path();
    let wrong_legacy = flip_fingerprint(observed.legacy_fingerprint());
    downgrade_to_v78(&db_path, wrong_legacy, true)?;

    let existing = inspect_existing_layout(&ws_root)?;
    let before = sqlite_bytes_snapshot(&db_path)?;

    let ro_error = WorkspaceStore::inspect_existing_read_only(&existing);
    assert!(
        matches!(
            ro_error,
            Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
        ),
        "expected ExistingWorkspaceBindingMismatch on read-only inspect, got {ro_error:?}"
    );
    let open_error = WorkspaceStore::open_existing(&existing);
    assert!(
        matches!(
            open_error,
            Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
        ),
        "expected ExistingWorkspaceBindingMismatch on open_existing, got {open_error:?}"
    );
    assert_eq!(
        sqlite_bytes_snapshot(&db_path)?,
        before,
        "rejected v78 migration must leave DB bytes untouched"
    );

    let connection = open_read_only_connection(&db_path)?;
    assert_eq!(query_user_version(&connection)?, 78);
    assert!(!query_table_exists(&connection, "workspace_root_binding")?);
    close_connection(connection)
}

#[test]
fn tampered_v78_db_with_unexpected_binding_table_fails_read_only_and_open_existing() -> TestResult {
    let temp = TempRoot::new("v78-forward-gate")?;
    let ws_root = temp.path().join("workspace");
    let (layout, observed, _registered) = create_v79_workspace(&ws_root, 0x79_0350)?;
    let db_path = layout.database_path();
    downgrade_to_v78(&db_path, observed.legacy_fingerprint(), false)?;

    let existing = inspect_existing_layout(&ws_root)?;
    let before = sqlite_bytes_snapshot(&db_path)?;

    assert!(matches!(
        WorkspaceStore::inspect_existing_read_only(&existing),
        Err(WorkspaceStoreError::DamagedSchema { .. })
    ));
    assert!(matches!(
        WorkspaceStore::inspect_existing_identity_read_only(&existing),
        Err(WorkspaceStoreError::DamagedSchema { .. })
    ));
    assert!(matches!(
        WorkspaceStore::inspect_existing_identity_live_read_only(&existing),
        Err(WorkspaceStoreError::DamagedSchema { .. })
    ));
    assert!(matches!(
        WorkspaceStore::doctor_existing_read_only(&existing),
        Err(WorkspaceStoreError::DamagedSchema { .. })
    ));
    assert!(matches!(
        WorkspaceStore::open_existing(&existing),
        Err(WorkspaceStoreError::DamagedSchema { .. })
    ));

    assert_eq!(
        sqlite_bytes_snapshot(&db_path)?,
        before,
        "rejected tampered v78 DB must leave DB bytes untouched"
    );

    let connection = open_read_only_connection(&db_path)?;
    assert_eq!(query_user_version(&connection)?, 78);
    close_connection(connection)
}

#[test]
fn tampered_v79_root_binding_rows_fail_open_read_only_and_health_with_damaged_schema() -> TestResult
{
    for tamper in [
        BindingTamper::DeleteRow,
        BindingTamper::MutateVolumeIdentity,
        BindingTamper::MutateRootInode,
        BindingTamper::InvalidFingerprintVersion,
    ] {
        assert_all_tampered_paths_fail_damaged_schema(tamper)?;
    }
    Ok(())
}

#[test]
fn copied_v79_state_dir_in_new_directory_fails_with_binding_mismatch() -> TestResult {
    let temp = TempRoot::new("copied-dir")?;
    let source_root = temp.path().join("source");
    let copied_root = temp.path().join("copied");
    let (source_layout, source_binding, _registered) =
        create_v79_workspace(&source_root, 0x79_0500)?;

    fs::create_dir_all(&copied_root)?;
    copy_dir_recursive(
        source_layout.state_root(),
        &copied_root.join(".heterarchy-forge"),
    )?;

    let copied_layout = inspect_existing_layout(&copied_root)?;
    let copied_binding = copied_layout.root_binding()?;
    assert_ne!(copied_binding.inode(), source_binding.inode());
    assert_ne!(
        copied_binding.stable_fingerprint(),
        source_binding.stable_fingerprint()
    );

    assert!(matches!(
        WorkspaceStore::open_existing(&copied_layout),
        Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
    ));
    assert!(matches!(
        WorkspaceStore::inspect_existing_read_only(&copied_layout),
        Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
    ));
    assert!(matches!(
        WorkspaceStore::inspect_existing_identity_live_read_only(&copied_layout),
        Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
    ));
    assert!(matches!(
        WorkspaceStore::doctor_existing_read_only(&copied_layout),
        Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
    ));

    // Even if workspace.root_path is rewritten to the copied path, the distinct
    // directory inode still mismatches the persisted v2 fingerprint.
    let connection = Connection::open(copied_layout.database_path())?;
    let updated = connection.execute(
        "UPDATE workspace SET root_path = ?1 WHERE singleton = 1",
        params![
            copied_layout
                .workspace_root()
                .as_os_str()
                .as_encoded_bytes()
        ],
    )?;
    assert_eq!(updated, 1);
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    close_connection(connection)?;

    assert!(matches!(
        WorkspaceStore::open_existing(&copied_layout),
        Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
    ));
    assert!(matches!(
        WorkspaceStore::inspect_existing_read_only(&copied_layout),
        Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch { .. })
    ));
    Ok(())
}

#[test]
fn same_volume_rename_relocation_preserves_stable_fingerprint_and_binding() -> TestResult {
    let temp = TempRoot::new("relocate")?;
    let before_root = temp.path().join("before");
    let after_root = temp.path().join("after");
    let (before_layout, before_binding, before_ws) = create_v79_workspace(&before_root, 0x79_0600)?;

    let conn_before = open_read_only_connection(&before_layout.database_path())?;
    let binding_row_before =
        read_root_binding_row(&conn_before)?.ok_or("missing initial workspace_root_binding row")?;
    close_connection(conn_before)?;

    fs::rename(&before_root, &after_root)?;

    let after_layout = inspect_existing_layout(&after_root)?;
    let after_binding = after_layout.root_binding()?;
    assert_eq!(after_binding.volume(), before_binding.volume());
    assert_eq!(after_binding.inode(), before_binding.inode());
    assert_eq!(
        after_binding.stable_fingerprint(),
        before_binding.stable_fingerprint()
    );

    let gate = WorkspaceStateExclusiveGate::acquire(
        after_layout.workspace_root(),
        after_binding.stable_fingerprint(),
    )?;
    let inspected = WorkspaceStore::inspect_relocation_under_exclusive(&after_layout, &gate)?;
    assert_eq!(inspected, before_ws);

    let relocated =
        WorkspaceStore::relocate_root_under_exclusive(&after_layout, &gate, &before_ws, ts(200)?)?;
    assert_eq!(relocated.id(), before_ws.id());
    assert_eq!(relocated.location_id(), before_ws.location_id());
    assert_eq!(relocated.root().as_path(), after_layout.workspace_root());
    assert_eq!(
        relocated.root_fingerprint(),
        before_binding.stable_fingerprint()
    );
    assert_eq!(
        relocated.revision(),
        WorkspaceRevision::new(before_ws.revision().get() + 1)?
    );
    drop(gate);

    let reopened = WorkspaceStore::open_existing(&after_layout)?;
    assert_eq!(reopened.workspace()?, relocated);
    assert_eq!(reopened.health()?.schema_version(), 79);
    drop(reopened);

    let conn_after = open_read_only_connection(&after_layout.database_path())?;
    let binding_row_after = read_root_binding_row(&conn_after)?
        .ok_or("missing relocated workspace_root_binding row")?;
    assert_eq!(binding_row_after, binding_row_before);
    assert_foreign_key_check_clean(&conn_after)?;
    close_connection(conn_after)?;

    let doctor = WorkspaceStore::doctor_existing_read_only(&after_layout)?;
    assert_eq!(doctor.schema_version(), 79);
    assert!(doctor.is_healthy());
    Ok(())
}
