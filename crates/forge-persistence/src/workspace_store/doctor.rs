use super::{
    BUSY_TIMEOUT, Connection, DOCTOR_STALE_PROBE_ROWS, DagDoctorReport, DatabaseOwnership,
    DiffDoctorReport, ExistingWorkspaceStateLayout, LIVE_IDENTITY_RETRY_LIMIT, LocationId,
    MAX_DOCTOR_SNAPSHOT_BYTES, MAX_DOCTOR_STALE_ROWS, MetadataExt, ObservedRootBinding, OpenFlags,
    OsStrExt, Path, PathBuf, RegisteredWorkspace, SystemTime, Uuid, WorkspaceId,
    WorkspaceLiveBinding, WorkspaceRevision, WorkspaceRootFingerprint, WorkspaceStateExclusiveGate,
    WorkspaceStateSharedGate, WorkspaceStore, WorkspaceStoreError, decode_workspace,
    ensure_database_identity, ensure_directory_identity, ensure_live_paths,
    ensure_sidecar_identities, fs, inspect_database, inspect_directory,
    inspect_read_only_workspace_identity, inspect_regular_file, is_retryable_live_identity_error,
    path_to_bytes_bounded, query_workspace_row, read_only_schema_shape, sidecar_path,
    validate_existing_workspace_binding_for_shape, validate_schema_shape_for_version,
    workspace_dags, workspace_diffs, workspace_recovery,
};

/// Health projection for a Workspace-local semantic database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceStoreHealth {
    pub(super) schema_version: i64,
    pub(super) application_id: i64,
    pub(super) journal_mode: String,
    pub(super) foreign_keys_enabled: bool,
    pub(super) synchronous: i64,
}

impl WorkspaceStoreHealth {
    pub const fn schema_version(&self) -> i64 {
        self.schema_version
    }

    pub const fn application_id(&self) -> i64 {
        self.application_id
    }

    pub fn journal_mode(&self) -> &str {
        &self.journal_mode
    }

    pub const fn foreign_keys_enabled(&self) -> bool {
        self.foreign_keys_enabled
    }

    pub const fn synchronous(&self) -> i64 {
        self.synchronous
    }

    pub const fn synchronous_full(&self) -> bool {
        self.synchronous == 2
    }
}

/// Result of one bounded `SQLite` consistency probe performed by the read-only
/// Workspace Doctor.  `SQLite`'s diagnostic strings are intentionally not
/// retained because they can contain unbounded/caller-controlled text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceDoctorIntegrity {
    Passed,
    Failed,
}

impl WorkspaceDoctorIntegrity {
    pub const fn passed(self) -> bool {
        matches!(self, Self::Passed)
    }
}

/// Bounded count returned by a stale-state Doctor query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceDoctorCount {
    pub(super) count: u16,
    pub(super) truncated: bool,
}

impl WorkspaceDoctorCount {
    pub(super) const fn new(count: u16, truncated: bool) -> Self {
        Self { count, truncated }
    }

    /// Number of rows observed, capped at the Doctor bound.
    pub const fn count(self) -> u16 {
        self.count
    }

    /// Whether at least one additional row existed beyond the reported cap.
    pub const fn truncated(self) -> bool {
        self.truncated
    }

    pub const fn is_empty(self) -> bool {
        self.count == 0 && !self.truncated
    }
}

/// Overall read-only Workspace Doctor outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceDoctorOutcome {
    Healthy,
    RecoveryRequired,
    Damaged,
}

/// Bounded, metadata-only health projection for one existing Workspace
/// database, including current Diff artifact expectations.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDoctorReport {
    pub(super) schema_version: i64,
    pub(super) application_id: i64,
    pub(super) location_id: LocationId,
    pub(super) workspace_id: WorkspaceId,
    pub(super) workspace_revision: WorkspaceRevision,
    pub(super) quick_check: WorkspaceDoctorIntegrity,
    pub(super) foreign_key_check: WorkspaceDoctorIntegrity,
    pub(super) stale_executions: WorkspaceDoctorCount,
    pub(super) dag_semantics: DagDoctorReport,
    pub(super) diff_references: DiffDoctorReport,
    pub(super) outcome: WorkspaceDoctorOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WorkspaceDoctorIdentity {
    pub(super) schema_version: i64,
    pub(super) application_id: i64,
    pub(super) location_id: LocationId,
    pub(super) workspace_id: WorkspaceId,
    pub(super) workspace_revision: WorkspaceRevision,
}

#[derive(Debug)]
pub(super) struct ReadOnlyWorkspaceIdentitySnapshot {
    pub(super) schema_version: i64,
    pub(super) application_id: i64,
    pub(super) workspace: RegisteredWorkspace,
}

pub(super) struct WorkspaceDoctorObservations {
    pub(super) quick_check: WorkspaceDoctorIntegrity,
    pub(super) foreign_key_check: WorkspaceDoctorIntegrity,
    pub(super) stale_executions: WorkspaceDoctorCount,
    pub(super) dag_semantics: DagDoctorReport,
    pub(super) diff_references: DiffDoctorReport,
}

impl WorkspaceDoctorReport {
    pub(super) fn new(
        identity: WorkspaceDoctorIdentity,
        observations: WorkspaceDoctorObservations,
    ) -> Self {
        let WorkspaceDoctorObservations {
            quick_check,
            foreign_key_check,
            stale_executions,
            dag_semantics,
            diff_references,
        } = observations;
        let damaged =
            !quick_check.passed() || !foreign_key_check.passed() || dag_semantics.is_damaged();
        let recovery_required = !stale_executions.is_empty() || stale_executions.truncated();
        let outcome = if damaged {
            WorkspaceDoctorOutcome::Damaged
        } else if recovery_required {
            WorkspaceDoctorOutcome::RecoveryRequired
        } else {
            WorkspaceDoctorOutcome::Healthy
        };
        Self {
            schema_version: identity.schema_version,
            application_id: identity.application_id,
            location_id: identity.location_id,
            workspace_id: identity.workspace_id,
            workspace_revision: identity.workspace_revision,
            quick_check,
            foreign_key_check,
            stale_executions,
            dag_semantics,
            diff_references,
            outcome,
        }
    }

    pub const fn schema_version(&self) -> i64 {
        self.schema_version
    }

    pub const fn application_id(&self) -> i64 {
        self.application_id
    }

    pub const fn location_id(&self) -> LocationId {
        self.location_id
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn workspace_revision(&self) -> WorkspaceRevision {
        self.workspace_revision
    }

    pub const fn quick_check(&self) -> WorkspaceDoctorIntegrity {
        self.quick_check
    }

    pub const fn foreign_key_check(&self) -> WorkspaceDoctorIntegrity {
        self.foreign_key_check
    }

    pub const fn stale_executions(&self) -> WorkspaceDoctorCount {
        self.stale_executions
    }

    pub const fn dag_semantics(&self) -> &DagDoctorReport {
        &self.dag_semantics
    }

    pub const fn outcome(&self) -> WorkspaceDoctorOutcome {
        self.outcome
    }

    pub const fn diff_references(&self) -> &DiffDoctorReport {
        &self.diff_references
    }

    pub const fn is_healthy(&self) -> bool {
        matches!(self.outcome, WorkspaceDoctorOutcome::Healthy)
    }

    pub const fn requires_recovery(&self) -> bool {
        matches!(self.outcome, WorkspaceDoctorOutcome::RecoveryRequired)
    }

    pub const fn is_damaged(&self) -> bool {
        matches!(self.outcome, WorkspaceDoctorOutcome::Damaged)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileIdentity {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) links: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DirectoryIdentity {
    pub(super) device: u64,
    pub(super) inode: u64,
}

impl DirectoryIdentity {
    pub(super) fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

impl FileIdentity {
    pub(super) fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            links: metadata.nlink(),
        }
    }
}

/// Build a `SQLite` URI without lossy path conversion.  Paths are encoded from
/// their native bytes so non-UTF-8 Workspace roots remain addressable.
pub(super) fn sqlite_uri(path: &Path, query: &str) -> String {
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-') {
            uri.push(char::from(*byte));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            uri.push('%');
            uri.push(char::from(HEX[usize::from(*byte >> 4)]));
            uri.push(char::from(HEX[usize::from(*byte & 0x0f)]));
        }
    }
    uri.push('?');
    uri.push_str(query);
    uri
}

/// Build an immutable `SQLite` URI.  Immutable mode never takes a write lock
/// and therefore cannot create WAL or SHM sidecars while a read-only Workspace
/// is being inspected.
pub(super) fn sqlite_read_only_uri(path: &Path) -> String {
    sqlite_uri(path, "immutable=1")
}

/// Build a normal read-only URI for a database whose existing WAL and SHM
/// sidecars are available.  Unlike immutable mode this connection can see
/// committed frames in the WAL snapshot.
pub(super) fn sqlite_read_only_wal_uri(path: &Path) -> String {
    sqlite_uri(path, "mode=ro")
}

pub(super) struct ReadOnlyDoctorDatabase {
    pub(super) path: PathBuf,
    pub(super) state_root: PathBuf,
    pub(super) state_root_identity: DirectoryIdentity,
    pub(super) workspace_root: PathBuf,
    pub(super) root_fingerprint: WorkspaceRootFingerprint,
    pub(super) root_binding: ObservedRootBinding,
    pub(super) database_identity: FileIdentity,
    pub(super) database_observation: DoctorFileObservation,
    pub(super) wal_identity: Option<FileIdentity>,
    pub(super) wal_observation: Option<DoctorFileObservation>,
    pub(super) shm_identity: Option<FileIdentity>,
    pub(super) shm_observation: Option<DoctorFileObservation>,
    pub(super) connection: Connection,
    pub(super) observation_policy: ReadOnlyObservationPolicy,
    pub(super) _snapshot: Option<DoctorSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadOnlyObservationPolicy {
    StableFiles,
    LiveWal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DoctorFileObservation {
    pub(super) identity: FileIdentity,
    pub(super) size: u64,
    pub(super) modified: SystemTime,
}

/// Opaque source-file observation captured with a read-only Workspace Doctor
/// report. Callers can revalidate it after external filesystem/Git observation
/// without holding a `SQLite` transaction across those effects.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceDoctorSourceObservation {
    pub(super) state_root_identity: DirectoryIdentity,
    pub(super) root_fingerprint: WorkspaceRootFingerprint,
    pub(super) database_identity: FileIdentity,
    pub(super) database_observation: DoctorFileObservation,
    pub(super) wal_identity: Option<FileIdentity>,
    pub(super) wal_observation: Option<DoctorFileObservation>,
    pub(super) shm_identity: Option<FileIdentity>,
    pub(super) shm_observation: Option<DoctorFileObservation>,
}

impl WorkspaceDoctorSourceObservation {
    /// Return whether the live Workspace database source still matches the
    /// exact root/database/WAL/SHM observation that produced the Doctor report.
    /// Any re-observation failure is conservatively treated as changed.
    pub fn is_unchanged(self, layout: &ExistingWorkspaceStateLayout) -> bool {
        self.ensure_unchanged(layout).is_ok()
    }

    pub(super) fn ensure_unchanged(
        self,
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<(), WorkspaceStoreError> {
        let database_path = layout.database_path();
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: layout.state_root(),
            state_root_identity: self.state_root_identity,
            workspace_root: layout.workspace_root(),
            root_fingerprint: self.root_fingerprint,
            database_path: &database_path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        for (path, expected) in [
            (&database_path, Some(self.database_observation)),
            (&sidecar_path(&database_path, "-wal"), self.wal_observation),
            (&sidecar_path(&database_path, "-shm"), self.shm_observation),
        ] {
            if doctor_file_observation(path, true)? != expected {
                return Err(WorkspaceStoreError::DatabasePathChanged(path.clone()));
            }
        }
        Ok(())
    }
}

/// Private source snapshot used when a live WAL is present.  Opening a
/// read-only WAL database may update `SQLite`'s shared-memory read marks on some
/// VFSes, so the source files are never opened by the Doctor itself.  The main
/// database and WAL are copied to a canonical temporary directory; `SQLite`
/// rebuilds a private temporary SHM index there.  Source observations are
/// checked before and after the copy/open and any concurrent change fails
/// closed rather than producing an unverified report.
#[derive(Debug)]
pub(super) struct DoctorSnapshot {
    pub(super) directory: PathBuf,
}

impl DoctorSnapshot {
    pub(super) fn create(
        source_database: &Path,
        source_wal: &Path,
    ) -> Result<Self, WorkspaceStoreError> {
        validate_doctor_snapshot_size(
            fs::metadata(source_database)
                .map_err(|source| WorkspaceStoreError::DatabasePathMetadata {
                    path: source_database.to_path_buf(),
                    source,
                })?
                .len(),
            fs::metadata(source_wal)
                .map_err(|source| WorkspaceStoreError::DatabasePathMetadata {
                    path: source_wal.to_path_buf(),
                    source,
                })?
                .len(),
        )?;
        let temp_dir = std::env::temp_dir();
        let temp_root = fs::canonicalize(&temp_dir).map_err(|source| {
            WorkspaceStoreError::DoctorSnapshotIo {
                operation: "resolve temporary root",
                path: temp_dir,
                source,
            }
        })?;
        let directory = temp_root.join(format!("heterarchy-forge-doctor-{}", Uuid::now_v7()));
        fs::create_dir(&directory).map_err(|source| WorkspaceStoreError::DoctorSnapshotIo {
            operation: "create directory",
            path: directory.clone(),
            source,
        })?;
        let copy = |source_path: &Path, name: &str| -> Result<(), WorkspaceStoreError> {
            fs::copy(source_path, directory.join(name)).map_err(|source| {
                WorkspaceStoreError::DoctorSnapshotIo {
                    operation: "copy database artifact",
                    path: source_path.to_path_buf(),
                    source,
                }
            })?;
            Ok(())
        };
        if let Err(error) = copy(source_database, "state.sqlite3")
            .and_then(|()| copy(source_wal, "state.sqlite3-wal"))
        {
            let _ignored = fs::remove_dir_all(&directory);
            return Err(error);
        }
        Ok(Self { directory })
    }

    pub(super) fn database_path(&self) -> PathBuf {
        self.directory.join("state.sqlite3")
    }
}

pub(super) fn validate_doctor_snapshot_size(
    database_bytes: u64,
    wal_bytes: u64,
) -> Result<(), WorkspaceStoreError> {
    let actual = database_bytes.checked_add(wal_bytes).ok_or(
        WorkspaceStoreError::DoctorSnapshotTooLarge {
            actual: u64::MAX,
            maximum: MAX_DOCTOR_SNAPSHOT_BYTES,
        },
    )?;
    if actual > MAX_DOCTOR_SNAPSHOT_BYTES {
        return Err(WorkspaceStoreError::DoctorSnapshotTooLarge {
            actual,
            maximum: MAX_DOCTOR_SNAPSHOT_BYTES,
        });
    }
    Ok(())
}

impl Drop for DoctorSnapshot {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.directory);
    }
}

impl ReadOnlyDoctorDatabase {
    pub(super) fn open(layout: &ExistingWorkspaceStateLayout) -> Result<Self, WorkspaceStoreError> {
        Self::open_with_mode(layout, false)
    }

    /// Open a stable read-only snapshot while the caller already holds the
    /// exclusive root gate.  The ordinary Doctor path acquires a shared gate;
    /// recovery must never attempt that nested lock.
    pub(super) fn open_under_exclusive(
        layout: &ExistingWorkspaceStateLayout,
        gate: &WorkspaceStateExclusiveGate,
    ) -> Result<Self, WorkspaceStoreError> {
        Self::open_with_mode_and_gate(layout, false, Some(gate))
    }

    /// Open a live read-only view. A paired WAL/SHM source stays on the
    /// original database so concurrent committed frames remain observable;
    /// an unpaired source uses the immutable no-sidecar path.
    pub(super) fn open_live(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<Self, WorkspaceStoreError> {
        Self::open_with_mode(layout, true)
    }

    pub(super) fn open_with_mode(
        layout: &ExistingWorkspaceStateLayout,
        allow_live_wal: bool,
    ) -> Result<Self, WorkspaceStoreError> {
        Self::open_with_mode_and_gate(layout, allow_live_wal, None)
    }

    pub(super) fn open_with_mode_and_gate(
        layout: &ExistingWorkspaceStateLayout,
        allow_live_wal: bool,
        exclusive_gate: Option<&WorkspaceStateExclusiveGate>,
    ) -> Result<Self, WorkspaceStoreError> {
        let path = layout.database_path();
        let state_root = layout.state_root().to_path_buf();
        let state_root_identity = inspect_directory(&state_root)?;
        let root_binding = layout
            .root_binding()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        let root_fingerprint = root_binding.stable_fingerprint();
        let _state_gate = match exclusive_gate {
            Some(gate) => {
                gate.ensure_root_binding(layout.workspace_root(), root_fingerprint)
                    .map_err(WorkspaceStoreError::StateGate)?;
                None
            }
            None => Some(
                WorkspaceStateSharedGate::acquire(layout.workspace_root(), root_fingerprint)
                    .map_err(WorkspaceStoreError::StateGate)?,
            ),
        };
        path_to_bytes_bounded(layout.workspace_root())?;

        let database_observation = doctor_file_observation(&path, true)?
            .ok_or_else(|| WorkspaceStoreError::MissingDatabase(path.clone()))?;
        let database_identity = database_observation.identity;
        let wal_path = sidecar_path(&path, "-wal");
        let shm_path = sidecar_path(&path, "-shm");
        let wal_observation = doctor_file_observation(&wal_path, true)?;
        let shm_observation = doctor_file_observation(&shm_path, true)?;
        let wal_identity = wal_observation.map(|observation| observation.identity);
        let shm_identity = shm_observation.map(|observation| observation.identity);
        if wal_identity.is_none() != shm_identity.is_none() {
            return Err(WorkspaceStoreError::DatabaseSidecarPairMismatch {
                wal: wal_path,
                shm: shm_path,
            });
        }
        if wal_identity.is_some() {
            fs::File::open(&shm_path).map_err(|source| {
                WorkspaceStoreError::DatabasePathMetadata {
                    path: shm_path.clone(),
                    source,
                }
            })?;
        }

        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI;
        let live_wal = allow_live_wal && wal_identity.is_some();
        let observation_policy = if live_wal {
            ReadOnlyObservationPolicy::LiveWal
        } else {
            ReadOnlyObservationPolicy::StableFiles
        };
        let snapshot = if wal_identity.is_some() && !live_wal {
            Some(DoctorSnapshot::create(&path, &wal_path)?)
        } else {
            None
        };
        let connection_path = snapshot
            .as_ref()
            .map_or_else(|| path.clone(), DoctorSnapshot::database_path);
        let uri = if snapshot.is_some() || live_wal {
            sqlite_read_only_wal_uri(&connection_path)
        } else {
            sqlite_read_only_uri(&connection_path)
        };
        let connection = Connection::open_with_flags(&uri, flags).map_err(|source| {
            WorkspaceStoreError::Open {
                path: path.clone(),
                source,
            }
        })?;
        let database = Self {
            path,
            state_root,
            state_root_identity,
            workspace_root: layout.workspace_root().to_path_buf(),
            root_fingerprint,
            root_binding,
            database_identity,
            database_observation,
            wal_identity,
            wal_observation,
            shm_identity,
            shm_observation,
            connection,
            observation_policy,
            _snapshot: snapshot,
        };
        database.ensure_live_observation()?;
        // Both pragmas are connection-local. Stable-file and immutable
        // observations cannot create or modify source state. An active WAL
        // read may update SQLite shared-memory read marks; identity fences
        // still reject replacement or disappearance.
        database.connection.busy_timeout(BUSY_TIMEOUT)?;
        database
            .connection
            .pragma_update(None, "foreign_keys", true)?;
        database
            .connection
            .pragma_update(None, "query_only", true)?;
        database.ensure_live_observation()?;
        Ok(database)
    }

    pub(super) fn source_observation(&self) -> WorkspaceDoctorSourceObservation {
        WorkspaceDoctorSourceObservation {
            state_root_identity: self.state_root_identity,
            root_fingerprint: self.root_fingerprint,
            database_identity: self.database_identity,
            database_observation: self.database_observation,
            wal_identity: self.wal_identity,
            wal_observation: self.wal_observation,
            shm_identity: self.shm_identity,
            shm_observation: self.shm_observation,
        }
    }

    pub(super) fn ensure_unchanged(&self) -> Result<(), WorkspaceStoreError> {
        self.ensure_identity()?;
        for (path, expected) in [
            (&self.path, Some(self.database_observation)),
            (&sidecar_path(&self.path, "-wal"), self.wal_observation),
            (&sidecar_path(&self.path, "-shm"), self.shm_observation),
        ] {
            if doctor_file_observation(path, true)? != expected {
                return Err(WorkspaceStoreError::DatabasePathChanged(path.clone()));
            }
        }
        Ok(())
    }

    pub(super) fn ensure_live_observation(&self) -> Result<(), WorkspaceStoreError> {
        match self.observation_policy {
            ReadOnlyObservationPolicy::StableFiles => self.ensure_unchanged(),
            ReadOnlyObservationPolicy::LiveWal => self.ensure_identity(),
        }
    }

    pub(super) fn ensure_identity(&self) -> Result<(), WorkspaceStoreError> {
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })?;
        Ok(())
    }
}

pub(super) fn doctor_file_observation(
    path: &Path,
    allow_missing: bool,
) -> Result<Option<DoctorFileObservation>, WorkspaceStoreError> {
    let Some(identity) = inspect_regular_file(path, allow_missing)? else {
        return Ok(None);
    };
    let metadata =
        fs::metadata(path).map_err(|source| WorkspaceStoreError::DatabasePathMetadata {
            path: path.to_path_buf(),
            source,
        })?;
    let modified =
        metadata
            .modified()
            .map_err(|source| WorkspaceStoreError::DatabasePathMetadata {
                path: path.to_path_buf(),
                source,
            })?;
    Ok(Some(DoctorFileObservation {
        identity,
        size: metadata.len(),
        modified,
    }))
}

pub(super) fn doctor_quick_check(
    connection: &Connection,
) -> Result<WorkspaceDoctorIntegrity, WorkspaceStoreError> {
    let mut statement = connection.prepare("PRAGMA quick_check(1)")?;
    let mut rows = statement.query([])?;
    let Some(row) = rows.next()? else {
        return Ok(WorkspaceDoctorIntegrity::Failed);
    };
    let result: String = row.get(0)?;
    Ok(if result.eq_ignore_ascii_case("ok") {
        WorkspaceDoctorIntegrity::Passed
    } else {
        WorkspaceDoctorIntegrity::Failed
    })
}

pub(super) fn doctor_foreign_key_check(
    connection: &Connection,
) -> Result<WorkspaceDoctorIntegrity, WorkspaceStoreError> {
    let mut statement = connection.prepare("PRAGMA foreign_key_check")?;
    let mut rows = statement.query([])?;
    Ok(if rows.next()?.is_some() {
        WorkspaceDoctorIntegrity::Failed
    } else {
        WorkspaceDoctorIntegrity::Passed
    })
}

pub(super) fn doctor_stale_count(
    connection: &Connection,
    query: &'static str,
) -> Result<WorkspaceDoctorCount, WorkspaceStoreError> {
    let mut statement = connection.prepare(query)?;
    let mut rows = statement.query([])?;
    let mut count = 0_usize;
    while rows.next()?.is_some() {
        count = count.saturating_add(1);
        if count == DOCTOR_STALE_PROBE_ROWS {
            return Ok(WorkspaceDoctorCount::new(
                u16::try_from(MAX_DOCTOR_STALE_ROWS).map_err(|_| {
                    WorkspaceStoreError::CorruptRecord {
                        field: "doctor.stale_count",
                        detail: "Doctor bound exceeds u16".to_owned(),
                    }
                })?,
                true,
            ));
        }
    }
    Ok(WorkspaceDoctorCount::new(
        u16::try_from(count).map_err(|_| WorkspaceStoreError::CorruptRecord {
            field: "doctor.stale_count",
            detail: "Doctor count exceeds u16".to_owned(),
        })?,
        false,
    ))
}

impl WorkspaceStore {
    /// Inspect one already-owned Workspace database without taking a write
    /// connection or changing any on-disk `SQLite` state.
    ///
    /// This is intentionally separate from [`Self::open_existing`], which opens
    /// only the current schema with a write-capable connection for
    /// restart/recovery. Read-only workspace listing and resolution must use
    /// this method so observing a candidate cannot create WAL/SHM files,
    /// rebind identity, or otherwise establish authority.
    pub fn inspect_existing_read_only(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        let path = layout.database_path();
        let state_root = layout.state_root().to_path_buf();
        let state_root_identity = inspect_directory(&state_root)?;
        let root_binding = layout
            .root_binding()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        path_to_bytes_bounded(layout.workspace_root())?;

        let database_before = inspect_regular_file(&path, true)?;
        let Some(database_before) = database_before else {
            return Err(WorkspaceStoreError::MissingDatabase(path));
        };
        let wal_path = sidecar_path(&path, "-wal");
        let shm_path = sidecar_path(&path, "-shm");
        let wal_before = inspect_regular_file(&wal_path, true)?;
        let shm_before = inspect_regular_file(&shm_path, true)?;

        if wal_before.is_none() != shm_before.is_none() {
            return Err(WorkspaceStoreError::DatabaseSidecarPairMismatch {
                wal: wal_path,
                shm: shm_path,
            });
        }
        if wal_before.is_some() {
            return Err(WorkspaceStoreError::ReadOnlyWalActive {
                wal: wal_path,
                shm: shm_path,
            });
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI;
        let immutable_uri = sqlite_read_only_uri(&path);
        let connection_result = Connection::open_with_flags(&immutable_uri, flags);
        let connection = connection_result.map_err(|source| WorkspaceStoreError::Open {
            path: path.clone(),
            source,
        })?;
        ensure_directory_identity(&state_root, state_root_identity)?;
        ensure_database_identity(&path, database_before)?;
        ensure_sidecar_identities(&wal_path, wal_before, &shm_path, shm_before)?;

        // These pragmas are connection-local and do not write the database.
        // In particular, do not call `configure_connection`: journal_mode and
        // synchronous configuration belong only to the write/recovery path.
        connection.busy_timeout(BUSY_TIMEOUT)?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update(None, "query_only", true)?;

        let ownership = match inspect_database(&connection) {
            Ok(ownership) => ownership,
            Err(WorkspaceStoreError::UnsupportedSchemaVersion {
                actual,
                maximum_supported,
            }) => {
                return Err(WorkspaceStoreError::UnsupportedForReadOnly {
                    actual,
                    maximum_supported,
                });
            }
            Err(error) => return Err(error),
        };
        if ownership == DatabaseOwnership::Fresh {
            return Err(WorkspaceStoreError::FreshDatabase);
        }
        let read_shape = read_only_schema_shape(ownership)?;
        validate_schema_shape_for_version(&connection, read_shape)?;
        // An immutable SQLite URI reports `journal_mode=delete` even when
        // the write connection uses WAL, because no journal can be opened or
        // changed by this connection.  Runtime durability policy belongs to
        // `open_existing`/`health`; read-only inspection validates ownership
        // and schema without issuing a mutating journal pragma.
        let workspace = query_workspace_row(&connection)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        validate_existing_workspace_binding_for_shape(
            &connection,
            &workspace,
            layout,
            &root_binding,
            read_shape,
        )?;
        let _recovery_lease = workspace_recovery::get(&connection, workspace.id())?;

        ensure_database_identity(&path, database_before)?;
        ensure_sidecar_identities(&wal_path, wal_before, &shm_path, shm_before)?;
        ensure_directory_identity(&state_root, state_root_identity)?;
        Ok(workspace)
    }

    /// Read only the current durable Workspace identity from an existing state
    /// root, including committed WAL frames when they are present.
    ///
    /// This uses the same immutable/private-snapshot boundary as Doctor but
    /// intentionally skips stale lifecycle, Diff, checkpoint, and DAG scans.
    /// It never initializes, migrates, reconciles, or mutates Workspace state.
    pub fn inspect_existing_identity_read_only(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        let root_fingerprint = layout
            .root_fingerprint()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        let _state_gate =
            WorkspaceStateSharedGate::acquire(layout.workspace_root(), root_fingerprint)
                .map_err(WorkspaceStoreError::StateGate)?;
        let database = ReadOnlyDoctorDatabase::open(layout)?;
        let snapshot = inspect_read_only_workspace_identity(&database, layout)?;
        database.ensure_unchanged()?;
        Ok(snapshot.workspace)
    }

    /// Read the current durable Workspace identity from one live read-only
    /// `SQLite` transaction while concurrent writers continue using WAL.
    ///
    /// Unlike the Doctor snapshot boundary, this operation does not require
    /// database/WAL byte metadata to remain quiescent. It anchors a normal
    /// read transaction, validates ownership and schema inside that snapshot,
    /// and fences the Workspace root plus database/WAL/SHM path identities
    /// before returning. No semantic row, schema, or journal policy is
    /// mutated; SQLite may update shared-memory read marks for an active WAL.
    pub fn inspect_existing_identity_live_read_only(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        let root_fingerprint = layout
            .root_fingerprint()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        let _state_gate =
            WorkspaceStateSharedGate::acquire(layout.workspace_root(), root_fingerprint)
                .map_err(WorkspaceStoreError::StateGate)?;
        let database_path = layout.database_path();
        let mut last_retryable = None;
        for _ in 0..LIVE_IDENTITY_RETRY_LIMIT {
            match Self::inspect_existing_identity_live_read_only_once(layout) {
                Ok(workspace) => return Ok(workspace),
                Err(error) if is_retryable_live_identity_error(&error, &database_path) => {
                    last_retryable = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(
            last_retryable.unwrap_or_else(|| WorkspaceStoreError::DatabasePathInvariant {
                path: database_path,
                detail: "live identity retry budget was unexpectedly empty",
            }),
        )
    }

    fn inspect_existing_identity_live_read_only_once(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        let database = ReadOnlyDoctorDatabase::open_live(layout)?;
        database.ensure_live_observation()?;
        let transaction = database.connection.unchecked_transaction()?;

        let ownership = match inspect_database(&transaction) {
            Ok(ownership) => ownership,
            Err(WorkspaceStoreError::UnsupportedSchemaVersion {
                actual,
                maximum_supported,
            }) => {
                return Err(WorkspaceStoreError::UnsupportedForReadOnly {
                    actual,
                    maximum_supported,
                });
            }
            Err(error) => return Err(error),
        };
        if ownership == DatabaseOwnership::Fresh {
            return Err(WorkspaceStoreError::FreshDatabase);
        }
        let read_shape = read_only_schema_shape(ownership)?;
        validate_schema_shape_for_version(&transaction, read_shape)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        validate_existing_workspace_binding_for_shape(
            &transaction,
            &workspace,
            layout,
            &database.root_binding,
            read_shape,
        )?;
        let _recovery_lease = workspace_recovery::get(&transaction, workspace.id())?;
        transaction.commit()?;
        database.ensure_live_observation()?;
        Ok(workspace)
    }

    /// Run a bounded, strictly read-only Doctor against an existing Workspace
    /// database.
    ///
    /// A pair of existing readable `-wal`/`-shm` sidecars is opened with a
    /// normal `SQLite` `mode=ro` URI so the snapshot includes committed WAL
    /// frames.  When no sidecars exist, immutable mode is used to guarantee
    /// that opening the database cannot create them.  A partial or replaced
    /// sidecar pair fails closed.  This method never migrates, configures
    /// journal mode, checkpoints, reconciles, or mutates semantic rows.
    pub fn doctor_existing_read_only(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<WorkspaceDoctorReport, WorkspaceStoreError> {
        let (report, _source) = Self::doctor_existing_read_only_observed(layout)?;
        Ok(report)
    }

    /// Run the same bounded read-only Doctor while also returning an opaque
    /// source observation that can be revalidated after external effects.
    pub fn doctor_existing_read_only_observed(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<(WorkspaceDoctorReport, WorkspaceDoctorSourceObservation), WorkspaceStoreError>
    {
        let root_fingerprint = layout
            .root_fingerprint()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        let _state_gate =
            WorkspaceStateSharedGate::acquire(layout.workspace_root(), root_fingerprint)
                .map_err(WorkspaceStoreError::StateGate)?;
        let database = ReadOnlyDoctorDatabase::open(layout)?;
        database.ensure_unchanged()?;

        let identity = inspect_read_only_workspace_identity(&database, layout)?;
        let workspace = &identity.workspace;

        let quick_check = doctor_quick_check(&database.connection)?;
        let foreign_key_check = doctor_foreign_key_check(&database.connection)?;
        let stale_executions = doctor_stale_count(
            &database.connection,
            "SELECT 1 FROM executions
             WHERE state IN (0, 1)
             ORDER BY updated_at_ms ASC, execution_id ASC
             LIMIT 257",
        )?;
        let dag_semantics = workspace_dags::doctor_current(&database.connection, workspace.id())?;
        let diff_references = workspace_diffs::doctor_references(&database.connection)?;
        let report = WorkspaceDoctorReport::new(
            WorkspaceDoctorIdentity {
                schema_version: identity.schema_version,
                application_id: identity.application_id,
                location_id: workspace.location_id(),
                workspace_id: workspace.id(),
                workspace_revision: workspace.revision(),
            },
            WorkspaceDoctorObservations {
                quick_check,
                foreign_key_check,
                stale_executions,
                dag_semantics,
                diff_references,
            },
        );
        database.ensure_unchanged()?;
        let source = database.source_observation();
        Ok((report, source))
    }
}
