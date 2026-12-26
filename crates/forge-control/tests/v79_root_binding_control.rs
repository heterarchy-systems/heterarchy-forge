use std::fs;
use std::path::{Path, PathBuf};

use forge_control::{
    ControlErrorCode, ForgeControl, RegisterLocationRequest, WorkspaceDoctorAggregateOutcome,
    WorkspaceDoctorRequest, WorkspaceRegistrationOutcome, WorkspaceRegistrationRequest,
};
use forge_domain::{
    EstablishWorkspace, LocationId, LocationRevision, RegisteredWorkspace, TimestampMillis,
    WorkspaceId, WorkspaceRevision, WorkspaceRoot, WorkspaceRootFingerprint,
};
use forge_persistence::{CURRENT_WORKSPACE_SCHEMA_VERSION, GlobalRegistry, WorkspaceStore};
use forge_workspace::{ObservedRootBinding, WorkspaceLocator, WorkspaceStateLayout};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type SqliteBytesSnapshot = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> TestResult<Self> {
        let path = std::env::temp_dir().join(format!(
            "heterarchy-forge-v79-control-{label}-{}-{}",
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

struct V78ControlFixture {
    _root: TempRoot,
    control: ForgeControl,
    location_id: LocationId,
    locator: WorkspaceLocator,
    db_path: PathBuf,
    observed: ObservedRootBinding,
    original_ws: RegisteredWorkspace,
}

#[derive(Debug)]
struct StoredRootBindingRow {
    workspace_id: Vec<u8>,
    fingerprint_version: i64,
    volume_identity_kind: i64,
    volume_identity: Vec<u8>,
    root_inode_le: Vec<u8>,
}

fn ts(value: i64) -> TestResult<TimestampMillis> {
    Ok(TimestampMillis::new(value)?)
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut raw = db_path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

fn sqlite_bytes_snapshot(db_path: &Path) -> TestResult<SqliteBytesSnapshot> {
    let main = fs::read(db_path)?;
    let wal_path = sidecar_path(db_path, "-wal");
    let shm_path = sidecar_path(db_path, "-shm");
    let wal = wal_path.exists().then(|| fs::read(&wal_path)).transpose()?;
    let shm = shm_path.exists().then(|| fs::read(&shm_path)).transpose()?;
    Ok((main, wal, shm))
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

fn downgrade_to_v78(db_path: &Path, stored_fingerprint: WorkspaceRootFingerprint) -> TestResult {
    let connection = Connection::open(db_path)?;
    connection.execute_batch("DROP TABLE workspace_root_binding;")?;
    let updated = connection.execute(
        "UPDATE workspace SET root_fingerprint = ?1 WHERE singleton = 1",
        params![stored_fingerprint.into_bytes().as_slice()],
    )?;
    assert_eq!(updated, 1);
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

fn create_v78_fixture(
    label: &str,
    seed: u128,
    tamper_legacy_fingerprint: bool,
) -> TestResult<V78ControlFixture> {
    let root = TempRoot::new(label)?;
    let location_root = root.path().join("location");
    let workspace_root = location_root.join("project");
    let registry_path = root.path().join("registry.sqlite3");
    fs::create_dir_all(&workspace_root)?;

    let location_id = LocationId::from_uuid(Uuid::from_u128(seed));
    let workspace_id = WorkspaceId::from_uuid(Uuid::from_u128(seed + 1));
    let mut control = ForgeControl::for_test(GlobalRegistry::open(&registry_path)?);
    let location = control.register_location(RegisterLocationRequest {
        id: location_id,
        name: "v79 control root binding fixture".to_owned(),
        selected_path: location_root,
        observed_at: ts(10)?,
    })?;

    let layout = WorkspaceStateLayout::initialize(&workspace_root)?;
    let observed = layout.root_binding()?;
    let establish = EstablishWorkspace::new(
        workspace_id,
        location.id(),
        WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
        observed.stable_fingerprint(),
        ts(20)?,
    );
    let store = WorkspaceStore::open(&layout, &establish)?;
    let original_ws = store.workspace()?;
    drop(store);

    let db_path = layout.database_path();
    let stored_fp = if tamper_legacy_fingerprint {
        flip_fingerprint(observed.legacy_fingerprint())
    } else {
        observed.legacy_fingerprint()
    };
    downgrade_to_v78(&db_path, stored_fp)?;

    let locator = WorkspaceLocator::new(location.id(), location.revision(), "project")?;
    Ok(V78ControlFixture {
        _root: root,
        control,
        location_id: location.id(),
        locator,
        db_path,
        observed,
        original_ws,
    })
}

#[test]
fn authentic_v78_workspace_probe_and_resolve_succeed_read_only_without_mutation() -> TestResult {
    let fixture = create_v78_fixture("read-only", 0xC079_0100, false)?;
    let before = sqlite_bytes_snapshot(&fixture.db_path)?;
    assert!(before.1.is_none() && before.2.is_none());

    let probe = fixture
        .control
        .probe_workspace_registration(&fixture.locator)?;
    assert_eq!(
        probe.root_fingerprint,
        fixture.observed.stable_fingerprint()
    );
    let probed_ws = probe
        .workspace
        .ok_or("expected existing v78 workspace to be projected by probe")?;
    assert_eq!(probed_ws.id(), fixture.original_ws.id());
    assert_eq!(probed_ws.location_id(), fixture.location_id);
    assert_eq!(probed_ws.revision(), fixture.original_ws.revision());
    assert_eq!(
        probed_ws.root_fingerprint(),
        fixture.observed.legacy_fingerprint()
    );

    let scope = fixture.control.resolve_workspace(
        fixture.location_id,
        LocationRevision::INITIAL,
        &fixture.locator,
    )?;
    assert_eq!(scope.workspace_id(), fixture.original_ws.id());
    assert_eq!(scope.workspace_revision(), fixture.original_ws.revision());
    assert_eq!(scope.locator(), &fixture.locator);

    assert_eq!(
        sqlite_bytes_snapshot(&fixture.db_path)?,
        before,
        "probe_workspace_registration and resolve_workspace must not mutate SQLite files"
    );

    let connection = open_read_only_connection(&fixture.db_path)?;
    assert_eq!(query_user_version(&connection)?, 78);
    assert!(!query_table_exists(&connection, "workspace_root_binding")?);
    close_connection(connection)
}

#[test]
fn probe_then_register_workspace_upgrades_v78_to_v79_preserving_identity_and_revision() -> TestResult
{
    let mut fixture = create_v78_fixture("upgrade", 0xC079_0200, false)?;
    let probe = fixture
        .control
        .probe_workspace_registration(&fixture.locator)?;
    assert_eq!(
        probe.root_fingerprint,
        fixture.observed.stable_fingerprint()
    );

    let different_proposal = WorkspaceId::from_uuid(Uuid::from_u128(0xC079_0299));
    assert_ne!(different_proposal, fixture.original_ws.id());
    let request = WorkspaceRegistrationRequest::new(
        fixture.locator.clone(),
        different_proposal,
        probe.root_fingerprint,
        ts(200)?,
    )?;

    let outcome = fixture.control.register_workspace(&request)?;
    let WorkspaceRegistrationOutcome::Confirmed(upgraded) = outcome else {
        return Err(format!("expected Confirmed outcome, got {outcome:?}").into());
    };
    assert_eq!(upgraded.id(), fixture.original_ws.id());
    assert_eq!(upgraded.location_id(), fixture.location_id);
    assert_eq!(upgraded.revision(), fixture.original_ws.revision());
    assert_eq!(upgraded.revision(), WorkspaceRevision::INITIAL);
    assert_eq!(
        upgraded.root_fingerprint(),
        fixture.observed.stable_fingerprint()
    );

    let connection = open_read_only_connection(&fixture.db_path)?;
    assert_eq!(
        query_user_version(&connection)?,
        CURRENT_WORKSPACE_SCHEMA_VERSION
    );
    let binding = connection
        .query_row(
            "SELECT workspace_id, fingerprint_version, volume_identity_kind,
                    volume_identity, root_inode_le
             FROM workspace_root_binding
             WHERE singleton = 1",
            [],
            |row| {
                Ok(StoredRootBindingRow {
                    workspace_id: row.get(0)?,
                    fingerprint_version: row.get(1)?,
                    volume_identity_kind: row.get(2)?,
                    volume_identity: row.get(3)?,
                    root_inode_le: row.get(4)?,
                })
            },
        )
        .optional()?
        .ok_or("missing workspace_root_binding row after register_workspace upgrade")?;
    assert_eq!(
        binding.workspace_id.as_slice(),
        fixture.original_ws.id().into_uuid().as_bytes()
    );
    assert_eq!(binding.fingerprint_version, 2);
    assert_eq!(
        binding.volume_identity_kind,
        fixture.observed.volume().kind().as_i64()
    );
    assert_eq!(
        binding.volume_identity,
        fixture.observed.volume().to_stored_bytes()
    );
    assert_eq!(
        binding.root_inode_le.as_slice(),
        &fixture.observed.inode().to_le_bytes()
    );
    assert_foreign_key_check_clean(&connection)?;
    close_connection(connection)?;

    let probe_after = fixture
        .control
        .probe_workspace_registration(&fixture.locator)?;
    assert_eq!(
        probe_after.root_fingerprint,
        fixture.observed.stable_fingerprint()
    );
    assert_eq!(probe_after.workspace.as_ref(), Some(&upgraded));

    let scope = fixture.control.resolve_workspace(
        fixture.location_id,
        LocationRevision::INITIAL,
        &fixture.locator,
    )?;
    let doctor = fixture
        .control
        .workspace_doctor(&WorkspaceDoctorRequest { scope })?;
    assert_eq!(doctor.report().schema_version(), 79);
    assert!(doctor.report().is_healthy());
    assert_eq!(doctor.outcome(), WorkspaceDoctorAggregateOutcome::Healthy);
    assert_eq!(doctor.report().workspace_id(), fixture.original_ws.id());
    assert_eq!(
        doctor.report().workspace_revision(),
        fixture.original_ws.revision()
    );
    Ok(())
}

#[test]
fn tampered_v78_workspace_fails_closed_on_probe_and_register_without_upgrading() -> TestResult {
    let mut fixture = create_v78_fixture("tampered", 0xC079_0300, true)?;
    let before = sqlite_bytes_snapshot(&fixture.db_path)?;
    assert!(before.1.is_none() && before.2.is_none());

    let probe_error = fixture
        .control
        .probe_workspace_registration(&fixture.locator)
        .err()
        .ok_or("tampered v78 workspace unexpectedly succeeded on probe_workspace_registration")?;
    assert_eq!(probe_error.code(), ControlErrorCode::WorkspaceRootConflict);

    let resolve_error = fixture
        .control
        .resolve_workspace(
            fixture.location_id,
            LocationRevision::INITIAL,
            &fixture.locator,
        )
        .err()
        .ok_or("tampered v78 workspace unexpectedly succeeded on resolve_workspace")?;
    assert_eq!(
        resolve_error.code(),
        ControlErrorCode::WorkspaceRootConflict
    );

    let request = WorkspaceRegistrationRequest::new(
        fixture.locator.clone(),
        WorkspaceId::from_uuid(Uuid::from_u128(0xC079_0399)),
        fixture.observed.stable_fingerprint(),
        ts(200)?,
    )?;
    let register_error = fixture
        .control
        .register_workspace(&request)
        .err()
        .ok_or("tampered v78 workspace unexpectedly succeeded on register_workspace")?;
    assert_eq!(
        register_error.code(),
        ControlErrorCode::WorkspaceRootConflict
    );

    assert_eq!(
        sqlite_bytes_snapshot(&fixture.db_path)?,
        before,
        "failed probe/register on tampered v78 workspace must not mutate or upgrade DB"
    );

    let connection = open_read_only_connection(&fixture.db_path)?;
    assert_eq!(query_user_version(&connection)?, 78);
    assert!(!query_table_exists(&connection, "workspace_root_binding")?);
    close_connection(connection)
}
