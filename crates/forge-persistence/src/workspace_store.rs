//! Durable semantic state for one explicitly selected Workspace.
//!
//! The Global Registry owns Location metadata only. This adapter owns the
//! database below one `WorkspaceStateLayout` and isolates Workspace identity and
//! Activity state from every other Workspace.

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use forge_domain::{
    ActivityCoordinatorActor, ActivityId, ActivityLeaseBatchLimit, ActivityLeaseProjection,
    ActivityLeaseRevision, ActivityListLimit, ActivityProjection, ActivityRevision, ActivityState,
    ActivitySuccessor, ApprovalDecision, ApprovalRequestId, ApprovalRevision,
    AuthorizedExecutionRead, AutoApprovalScope, AutoApprovalScopeId, BeginDiffPurge,
    BeginExecution, BootstrapActivity, BootstrapActivityDecision, ClaimRecoveryLease,
    CloseActivity, CompleteDiffPurge, CompleteExecution, CreateActivity, DagHeadRevision,
    DagRevision, DagRevisionNumber, DiffId, DiffListLimit, DiffPurgeRecord, DiffRetentionKeepCount,
    DiffRetentionPlan, DiffRetentionPlanLimit, EstablishWorkspace, ExecutionAgentProvenance,
    ExecutionAuthorizationRequest, ExecutionGrant, ExecutionGrantId, ExecutionGrantRevision,
    ExecutionId, ExecutionListLimit, ExecutionOutputCursor, ExecutionOutputEvent,
    ExecutionOutputRead, FailExecution, GoalEvidenceRef, GoalId, GoalListLimit, GoalReview,
    GoalRevision, GoalWorkAttribution, LocationId, MarkExecutionRunning, PolicyRevision,
    ReconcileExpiredActivities, RecoveryLeaseDurationMillis, RecoveryMaintenanceLease,
    RegisteredActivity, RegisteredApprovalRequest, RegisteredDagNode, RegisteredDiffEvidence,
    RegisteredExecution, RegisteredGoal, RegisteredWorkspace, ReleaseActivityLease,
    ReleaseRecoveryLease, RenewActivityLease, RenewRecoveryLease, RuntimeInstanceId,
    SetActivityState, TimestampMillis, VerificationInputEvidence, VerificationProjection,
    WorkspaceId, WorkspacePolicy, WorkspaceRevision, WorkspaceRoot, WorkspaceRootDecision,
    WorkspaceRootDecisionError, WorkspaceRootFingerprint, decide_bootstrap_activity,
    decide_workspace_root,
};
use forge_workspace::{
    ExistingWorkspaceStateLayout, ObservedRootBinding, StateLayoutError,
    WorkspaceStateExclusiveGate, WorkspaceStateGateError, WorkspaceStateLayout,
    WorkspaceStateSharedGate,
};
use rusqlite::types::Value;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Row, Rows, Transaction, TransactionBehavior, params,
    params_from_iter,
};
use thiserror::Error;
use uuid::Uuid;

mod activities;
mod agent_dag_readback;
mod approval_cleanup;
mod dag_node_receipt_refs;
mod doctor;
mod error;
mod evaluation_evidence;
mod execution_evidence;
mod executions_approvals;
mod goals_dags;
mod home_transfer;
mod recovery_maintenance;
mod recovery_run;
mod relocation;
mod schema;

pub(crate) use activities::encode_activity_state;
use activities::{
    associate_work_evidence, decode_activity, decode_activity_id, decode_workspace,
    map_execution_journal_error, map_root_decision_error, path_to_bytes_bounded,
    query_activity_row, query_workspace_row, validate_activity_workspace, validate_goal_actor,
};
#[cfg(test)]
use doctor::validate_doctor_snapshot_size;
use doctor::{
    DirectoryIdentity, FileIdentity, ReadOnlyDoctorDatabase, ReadOnlyWorkspaceIdentitySnapshot,
};
pub use doctor::{
    WorkspaceDoctorCount, WorkspaceDoctorIntegrity, WorkspaceDoctorOutcome, WorkspaceDoctorReport,
    WorkspaceDoctorSourceObservation, WorkspaceStoreHealth,
};
pub use error::WorkspaceStoreError;
pub use evaluation_evidence::{
    EvaluationAssignmentReview, EvaluationAssignmentSubmission, EvaluationEvidenceMutationIdentity,
    EvaluationT1ClosureOutcome,
};
pub use recovery_run::RecoveryRunOperation;
#[cfg(test)]
use schema::DROPPED_V78_TABLES;
use schema::{
    DatabaseOwnership, WorkspaceSchemaShape, application_id, ensure_directory_identity,
    inspect_database, inspect_directory, inspect_read_only_workspace_identity,
    inspect_regular_file, map_agent_operations_migration_error, observe_root_fingerprint,
    prepare_database, prepare_database_current_only, read_only_schema_shape, runtime_policy,
    schema_version, sidecar_path, validate_owned_database, validate_runtime_policy,
    validate_schema_shape_for_version,
};
pub(crate) use schema::{
    bounded_schema_sql, collect_bounded_metadata, schema_sql_matches, table_columns,
};
mod goal_deletion;
mod goal_mutation;
pub use dag_node_receipt_refs::{
    CurrentDagNodeReceiptRefScope, CurrentDagNodeReceiptRefsSnapshot, DagNodeCompletionReceiptRef,
    DagNodeCompletionReceiptRefIdentity,
};
pub use goal_deletion::{GoalDeletionAdmission, GoalDeletionStore};

use crate::workspace_activity_successors::{self, ActivitySuccessorStoreError};
use crate::workspace_admission_envelopes;
use crate::workspace_agent_assignments;
use crate::workspace_agent_binding_activation;
use crate::workspace_agent_binding_rejections;
use crate::workspace_agent_binding_reservations;
use crate::workspace_agent_dag::{self, AgentDagPlanCommitResult, AgentDagStoreError};
use crate::workspace_agent_delegation;
use crate::workspace_agent_departure_reconciliation;
use crate::workspace_agent_events::{self, AgentEventStoreError};
use crate::workspace_agent_migration;
use crate::workspace_agents::{self, AgentStoreError};
use crate::workspace_approvals::{self, ApprovalStoreError};
use crate::workspace_coordinators::{self, CoordinatorStoreError};
use crate::workspace_dags::{self, DagDoctorReport};
use crate::workspace_diffs::{self, DiffDoctorReport, DiffStoreError};
use crate::workspace_effect_fact_outbox;
use crate::workspace_executions::{self, ExecutionStoreError};
use crate::workspace_goal_creation_watermarks;
use crate::workspace_goal_deletion;
use crate::workspace_goal_mutations;
use crate::workspace_goals::{self, GoalCompletionReceipt, GoalEvidenceRecord, GoalStoreError};
use crate::workspace_queue_settings::{
    self, QueueSettings, QueueSettingsRevision, RegisteredQueueSettings,
    WorkspaceQueueSettingsStoreError,
};
use crate::workspace_recovery::{self, RecoveryStoreError};
use crate::workspace_root_binding;
use crate::workspace_semantic_events;
use crate::workspace_verification::{self, VerificationStoreError};
use crate::workspace_writer_leases::{self, WriterLeaseStoreError};

/// `SQLite` application marker for Workspace-local databases.
///
/// This is deliberately different from the Global Registry marker.
pub const WORKSPACE_APPLICATION_ID: i64 = 0x4846_5753;

/// Current version of the Workspace-local `SQLite` schema.
pub const CURRENT_SCHEMA_VERSION: i64 = 79;
const MIN_SUPPORTED_LEGACY_SCHEMA_VERSION: i64 = 30;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const LIVE_IDENTITY_RETRY_LIMIT: usize = 8;
const MAX_SCHEMA_SQL_BYTES: usize = 16 * 1024;
const MAX_SCHEMA_METADATA_ROWS: usize = 512;
const MAX_SCHEMA_NAME_BYTES: usize = 256;
const ID_BYTES: usize = 16;
const ID_BYTES_I64: i64 = 16;
const FINGERPRINT_BYTES: usize = 16;
const FINGERPRINT_BYTES_I64: i64 = 16;
const MAX_WORKSPACE_ROOT_BYTES: usize = 4_096;
const MAX_DOCTOR_STALE_ROWS: usize = 256;
const DOCTOR_STALE_PROBE_ROWS: usize = MAX_DOCTOR_STALE_ROWS + 1;
const MAX_DOCTOR_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

const EXPECTED_WORKSPACE_TABLE_SQL: &str = "CREATE TABLE workspace (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), workspace_id BLOB NOT NULL UNIQUE CHECK(length(workspace_id) = 16), location_id BLOB NOT NULL CHECK(length(location_id) = 16), root_path BLOB NOT NULL, root_fingerprint BLOB NOT NULL CHECK(length(root_fingerprint) = 16), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0), revision INTEGER NOT NULL CHECK(revision >= 1))";
const EXPECTED_ACTIVITIES_TABLE_SQL: &str = "CREATE TABLE activities (activity_id BLOB PRIMARY KEY NOT NULL CHECK(length(activity_id) = 16), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id), state INTEGER NOT NULL CHECK(state IN (0, 1, 2)), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0), revision INTEGER NOT NULL CHECK(revision >= 1), lease_owner_id BLOB CHECK(lease_owner_id IS NULL OR length(lease_owner_id) = 16), lease_until_ms INTEGER CHECK(lease_until_ms IS NULL OR lease_until_ms >= 0), lease_revision INTEGER NOT NULL CHECK(lease_revision >= 1), CHECK((lease_owner_id IS NULL) = (lease_until_ms IS NULL)))";
const EXPECTED_ACTIVITIES_INDEX_SQL: &str = "CREATE INDEX activities_workspace_updated_idx ON activities(workspace_id, updated_at_ms DESC, activity_id DESC)";
const EXPECTED_ACTIVITIES_LEASE_INDEX_SQL: &str = "CREATE INDEX activities_workspace_lease_idx ON activities(workspace_id, state, lease_until_ms, activity_id)";

const EXPECTED_WORKSPACE_COLUMNS: [(&str, &str, i64, i64); 8] = [
    ("singleton", "INTEGER", 0, 1),
    ("workspace_id", "BLOB", 1, 0),
    ("location_id", "BLOB", 1, 0),
    ("root_path", "BLOB", 1, 0),
    ("root_fingerprint", "BLOB", 1, 0),
    ("created_at_ms", "INTEGER", 1, 0),
    ("updated_at_ms", "INTEGER", 1, 0),
    ("revision", "INTEGER", 1, 0),
];
const EXPECTED_ACTIVITY_COLUMNS: [(&str, &str, i64, i64); 9] = [
    ("activity_id", "BLOB", 1, 1),
    ("workspace_id", "BLOB", 1, 0),
    ("state", "INTEGER", 1, 0),
    ("created_at_ms", "INTEGER", 1, 0),
    ("updated_at_ms", "INTEGER", 1, 0),
    ("revision", "INTEGER", 1, 0),
    ("lease_owner_id", "BLOB", 0, 0),
    ("lease_until_ms", "INTEGER", 0, 0),
    ("lease_revision", "INTEGER", 1, 0),
];

const WORKSPACE_BY_SINGLETON_QUERY: &str = "SELECT length(CAST(workspace_id AS BLOB)),
            length(CAST(location_id AS BLOB)),
            length(CAST(root_path AS BLOB)),
            length(CAST(root_fingerprint AS BLOB)),
            workspace_id, location_id, root_path, root_fingerprint,
            created_at_ms, updated_at_ms, revision
        FROM workspace
        WHERE singleton = 1";

const ACTIVITY_SELECT_COLUMNS: &str = "length(CAST(activity_id AS BLOB)),
            length(CAST(workspace_id AS BLOB)),
            length(CAST(lease_owner_id AS BLOB)),
            activity_id, workspace_id, state, created_at_ms, updated_at_ms, revision,
            lease_owner_id, lease_until_ms, lease_revision";

const ACTIVITY_BY_ID_QUERY: &str = "SELECT length(CAST(activity_id AS BLOB)),
            length(CAST(workspace_id AS BLOB)),
            length(CAST(lease_owner_id AS BLOB)),
            activity_id, workspace_id, state, created_at_ms, updated_at_ms, revision,
            lease_owner_id, lease_until_ms, lease_revision
        FROM activities
        WHERE activity_id = ?1";

const ACTIVITY_LIST_QUERY: &str = "SELECT length(CAST(activity_id AS BLOB)),
            length(CAST(workspace_id AS BLOB)),
            length(CAST(lease_owner_id AS BLOB)),
            activity_id, workspace_id, state, created_at_ms, updated_at_ms, revision,
            lease_owner_id, lease_until_ms, lease_revision
        FROM activities
        ORDER BY workspace_id ASC, updated_at_ms DESC, activity_id DESC
        LIMIT ?1";

/// SQLite-backed Workspace semantic authority.
type ApprovalExecutionGrantReadback = workspace_approvals::ApprovalExecutionGrantReadback;

pub struct WorkspaceStore {
    path: PathBuf,
    state_root: PathBuf,
    state_root_identity: DirectoryIdentity,
    workspace_root: PathBuf,
    root_fingerprint: WorkspaceRootFingerprint,
    root_binding: ObservedRootBinding,
    database_identity: FileIdentity,
    wal_identity: Option<FileIdentity>,
    shm_identity: Option<FileIdentity>,
    connection: Connection,
    _state_gate: Option<WorkspaceStateSharedGate>,
    #[cfg(test)]
    batch_transaction_count: u64,
}

/// Opaque physical and durable Workspace binding captured from one checked
/// `WorkspaceStore`. It carries no WAL/SHM identity because those sidecars are
/// SQLite-managed and may rotate while a journal remains admitted.
#[must_use]
#[derive(Clone, PartialEq, Eq)]
pub struct WorkspaceJournalBinding {
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
    location_id: LocationId,
    workspace_root: PathBuf,
    state_root: PathBuf,
    database_path: PathBuf,
    root_fingerprint: WorkspaceRootFingerprint,
    state_root_identity: DirectoryIdentity,
    database_identity: FileIdentity,
}

impl fmt::Debug for WorkspaceJournalBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkspaceJournalBinding")
            .field("workspace_id", &self.workspace_id)
            .field("workspace_revision", &self.workspace_revision)
            .field("location_id", &self.location_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy)]
enum ExistingOpenPolicy<'a> {
    Restart,
    Journal(&'a WorkspaceJournalBinding),
    Relocation(&'a RegisteredWorkspace),
}

impl ExistingOpenPolicy<'_> {
    fn path_matches(self, workspace: &RegisteredWorkspace, path: &Path) -> bool {
        match self {
            Self::Relocation(expected) => workspace == expected,
            _ => workspace.root().as_path() == path,
        }
    }
}

impl WorkspaceJournalBinding {
    /// Logical durable binding for immutable history. Live file identities
    /// remain checked through this opaque binding at every effect boundary.
    pub fn recovery_history_digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"forge.recovery.binding.v1\0");
        hash.update(self.workspace_id.into_uuid().as_bytes());
        hash.update(self.workspace_revision.get().to_le_bytes());
        hash.update(self.location_id.into_uuid().as_bytes());
        hash.update(self.root_fingerprint.as_bytes());
        for path in [&self.workspace_root, &self.state_root, &self.database_path] {
            let bytes = path.as_os_str().as_bytes();
            hash.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
            hash.update(bytes);
        }
        hash.finalize().into()
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn workspace_revision(&self) -> WorkspaceRevision {
        self.workspace_revision
    }

    pub const fn location_id(&self) -> LocationId {
        self.location_id
    }

    fn validate_layout(
        &self,
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<WorkspaceRootFingerprint, WorkspaceStoreError> {
        let root_fingerprint = layout
            .root_fingerprint()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        if self.workspace_root != layout.workspace_root()
            || self.state_root != layout.state_root()
            || self.database_path != layout.database_path()
        {
            return Err(WorkspaceStoreError::WorkspaceJournalBindingPathMismatch);
        }
        if self.root_fingerprint != root_fingerprint {
            return Err(WorkspaceStoreError::WorkspaceRootBindingConflict {
                expected: self.root_fingerprint,
                observed: root_fingerprint,
            });
        }
        let wal_path = sidecar_path(&self.database_path, "-wal");
        let shm_path = sidecar_path(&self.database_path, "-shm");
        let wal_identity = inspect_regular_file(&wal_path, true)?;
        let shm_identity = inspect_regular_file(&shm_path, true)?;
        if wal_identity.is_none() != shm_identity.is_none() {
            return Err(WorkspaceStoreError::DatabaseSidecarPairMismatch {
                wal: wal_path,
                shm: shm_path,
            });
        }
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: layout.state_root(),
            state_root_identity: self.state_root_identity,
            workspace_root: layout.workspace_root(),
            root_fingerprint,
            database_path: &self.database_path,
            database_identity: self.database_identity,
            wal_identity,
            shm_identity,
        })?;
        Ok(root_fingerprint)
    }
}

/// A durable lifecycle fact that blocks deletion of a Workspace state root.
///
/// The preflight deliberately treats stale-looking nonterminal state as a
/// blocker.  Recovery or an owner-authorized stop must resolve it first; this
/// operation never infers that a foreign process has exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceStateRemovalBlocker {
    OpenActivity,
    ActiveExecution,
    ActiveWriterLease,
    RecoveryMaintenanceLease,
}

impl fmt::Debug for WorkspaceStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkspaceStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl WorkspaceStore {
    /// Open the database reserved by a layout, establishing or confirming the
    /// supplied Workspace observation.
    pub fn open<C>(layout: &WorkspaceStateLayout, command: C) -> Result<Self, WorkspaceStoreError>
    where
        C: Borrow<EstablishWorkspace>,
    {
        Self::open_or_establish(layout, command)
    }

    /// Open or establish the Workspace identity atomically.
    pub fn open_or_establish<C>(
        layout: &WorkspaceStateLayout,
        command: C,
    ) -> Result<Self, WorkspaceStoreError>
    where
        C: Borrow<EstablishWorkspace>,
    {
        Self::open_or_establish_with_timeout(layout, command, BUSY_TIMEOUT)
    }

    /// Open an already-owned Workspace state database without establishing,
    /// rebinding, or creating any durable identity.
    ///
    /// This is the restart/recovery entry point.  Callers that need to create
    /// a new state directory must use `open_or_establish`; an existing open
    /// rejects a missing database, fresh database, unowned database, and a
    /// missing Workspace identity row.
    pub fn open_existing(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<Self, WorkspaceStoreError> {
        Self::open_existing_with_timeout(layout, BUSY_TIMEOUT)
    }

    /// Capture an opaque binding for journal writes against this exact
    /// Workspace identity and physical state layout. The binding is only
    /// minted from a checked live store and cannot be constructed externally.
    pub fn journal_binding(&self) -> Result<WorkspaceJournalBinding, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        if workspace.root().as_path() != self.workspace_root
            || workspace.root_fingerprint() != self.root_fingerprint
        {
            return Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch {
                stored_root: workspace.root().as_path().to_path_buf(),
                observed_root: self.workspace_root.clone(),
                stored_fingerprint: workspace.root_fingerprint(),
                observed_fingerprint: self.root_fingerprint,
            });
        }
        self.ensure_live_binding()?;
        Ok(WorkspaceJournalBinding {
            workspace_id: workspace.id(),
            workspace_revision: workspace.revision(),
            location_id: workspace.location_id(),
            workspace_root: self.workspace_root.clone(),
            state_root: self.state_root.clone(),
            database_path: self.path.clone(),
            root_fingerprint: self.root_fingerprint,
            state_root_identity: self.state_root_identity,
            database_identity: self.database_identity,
        })
    }

    /// Open an existing current-schema Workspace using an exact previously
    /// captured journal binding. This path never initializes or migrates.
    pub fn open_existing_journal(
        layout: &ExistingWorkspaceStateLayout,
        binding: &WorkspaceJournalBinding,
    ) -> Result<Self, WorkspaceStoreError> {
        binding.validate_layout(layout)?;
        let root_fingerprint = layout
            .root_fingerprint()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        let gate = WorkspaceStateSharedGate::acquire(layout.workspace_root(), root_fingerprint)
            .map_err(WorkspaceStoreError::StateGate)?;
        binding.validate_layout(layout)?;
        Self::open_existing_with_timeout_and_gate_policy(
            layout,
            BUSY_TIMEOUT,
            Some(gate),
            || Ok(()),
            ExistingOpenPolicy::Journal(binding),
        )
    }

    /// Validate that a state root may be removed while the caller retains the
    /// matching exclusive root-directory gate. It performs no semantic
    /// transition, but opens the normal checked `SQLite` connection to validate
    /// current schema and runtime policy; it is therefore not a read-only
    /// diagnostic API. Expired foreign authority remains a blocker.
    ///
    /// A valid initialized state root that has never received a `SQLite`
    /// database is removable. A missing main database with either `SQLite`
    /// sidecar remains corruption and fails closed.
    pub fn preflight_state_removal_under_exclusive(
        layout: &ExistingWorkspaceStateLayout,
        gate: &WorkspaceStateExclusiveGate,
        expected_location_id: LocationId,
    ) -> Result<Option<RegisteredWorkspace>, WorkspaceStoreError> {
        let root_fingerprint = layout
            .root_fingerprint()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        gate.ensure_root_binding(layout.workspace_root(), root_fingerprint)
            .map_err(WorkspaceStoreError::StateGate)?;

        let path = layout.database_path();
        let database = inspect_regular_file(&path, true)?;
        if database.is_none() {
            let wal = sidecar_path(&path, "-wal");
            let shm = sidecar_path(&path, "-shm");
            if inspect_regular_file(&wal, true)?.is_some() {
                return Err(WorkspaceStoreError::DatabaseSidecarWithoutMain(wal));
            }
            if inspect_regular_file(&shm, true)?.is_some() {
                return Err(WorkspaceStoreError::DatabaseSidecarWithoutMain(shm));
            }
            gate.ensure_root_binding(layout.workspace_root(), root_fingerprint)
                .map_err(WorkspaceStoreError::StateGate)?;
            return Ok(None);
        }

        let store =
            Self::open_existing_with_timeout_and_gate(layout, BUSY_TIMEOUT, None, || Ok(()))?;
        let workspace = store.workspace()?;
        if workspace.location_id() != expected_location_id {
            return Err(WorkspaceStoreError::StateRemovalLocationMismatch {
                expected: expected_location_id,
                actual: workspace.location_id(),
            });
        }
        if let Some(blocker) = store.state_removal_blocker(workspace.id())? {
            return Err(WorkspaceStoreError::StateRemovalBlocked(blocker));
        }
        drop(store);
        gate.ensure_root_binding(layout.workspace_root(), root_fingerprint)
            .map_err(WorkspaceStoreError::StateGate)?;
        Ok(Some(workspace))
    }

    fn open_existing_with_timeout(
        layout: &ExistingWorkspaceStateLayout,
        busy_timeout: Duration,
    ) -> Result<Self, WorkspaceStoreError> {
        let root_fingerprint = layout
            .root_fingerprint()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        let gate = WorkspaceStateSharedGate::acquire(layout.workspace_root(), root_fingerprint)
            .map_err(WorkspaceStoreError::StateGate)?;
        Self::open_existing_with_timeout_and_gate(layout, busy_timeout, Some(gate), || Ok(()))
    }

    fn open_existing_with_timeout_and_gate<F>(
        layout: &ExistingWorkspaceStateLayout,
        busy_timeout: Duration,
        state_gate: Option<WorkspaceStateSharedGate>,
        after_sidecar_observation: F,
    ) -> Result<Self, WorkspaceStoreError>
    where
        F: FnOnce() -> Result<(), WorkspaceStoreError>,
    {
        Self::open_existing_with_timeout_and_gate_policy(
            layout,
            busy_timeout,
            state_gate,
            after_sidecar_observation,
            ExistingOpenPolicy::Restart,
        )
    }

    fn open_existing_with_timeout_and_gate_policy<F>(
        layout: &ExistingWorkspaceStateLayout,
        busy_timeout: Duration,
        state_gate: Option<WorkspaceStateSharedGate>,
        after_sidecar_observation: F,
        policy: ExistingOpenPolicy<'_>,
    ) -> Result<Self, WorkspaceStoreError>
    where
        F: FnOnce() -> Result<(), WorkspaceStoreError>,
    {
        let path = layout.database_path();
        let state_root = layout.state_root().to_path_buf();
        let state_root_identity = inspect_directory(&state_root)?;
        let root_binding = layout
            .root_binding()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        let root_fingerprint = root_binding.stable_fingerprint();
        let database_before = inspect_regular_file(&path, true)?;
        if database_before.is_none() {
            return Err(WorkspaceStoreError::MissingDatabase(path));
        }
        let wal_path = sidecar_path(&path, "-wal");
        let shm_path = sidecar_path(&path, "-shm");
        let wal_before = inspect_regular_file(&wal_path, true)?;
        let shm_before = inspect_regular_file(&shm_path, true)?;
        after_sidecar_observation()?;
        let flags = OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let connection = Connection::open_with_flags(&path, flags).map_err(|source| {
            WorkspaceStoreError::Open {
                path: path.clone(),
                source,
            }
        })?;
        let database_after = inspect_regular_file(&path, false)?.ok_or_else(|| {
            WorkspaceStoreError::DatabasePathInvariant {
                path: path.clone(),
                detail: "SQLite open returned without a regular database file",
            }
        })?;
        if database_before != Some(database_after) {
            return Err(WorkspaceStoreError::DatabasePathChanged(path));
        }
        ensure_directory_identity(&state_root, state_root_identity)?;
        let mut store = Self {
            path,
            state_root,
            state_root_identity,
            workspace_root: layout.workspace_root().to_path_buf(),
            root_fingerprint,
            root_binding,
            database_identity: database_after,
            wal_identity: wal_before,
            shm_identity: shm_before,
            connection,
            _state_gate: state_gate,
            #[cfg(test)]
            batch_transaction_count: 0,
        };
        match policy {
            ExistingOpenPolicy::Restart => {
                prepare_database(
                    &mut store.connection,
                    busy_timeout,
                    false,
                    &store.workspace_root,
                    &store.root_binding,
                )?;
            }
            ExistingOpenPolicy::Relocation(_) => {
                prepare_database_current_only(&mut store.connection, busy_timeout)?;
            }
            ExistingOpenPolicy::Journal(binding) => {
                prepare_database_current_only(&mut store.connection, busy_timeout)?;
                binding.validate_layout(layout)?;
            }
        }
        // WAL/SHM files are SQLite-owned ephemeral sidecars. Another valid
        // connection may create or rotate them between the pre-open
        // observation and this connection joining the WAL. Rebase only after
        // SQLite has opened/configured the database, then require that exact
        // identity to remain stable for each subsequent operation.
        store.capture_sidecar_identities()?;
        store.ensure_live_binding()?;
        store.validate_opened_existing_workspace(layout, policy)?;
        store.capture_sidecar_identities()?;
        store.ensure_live_binding()?;
        Ok(store)
    }

    fn validate_opened_existing_workspace(
        &self,
        layout: &ExistingWorkspaceStateLayout,
        policy: ExistingOpenPolicy<'_>,
    ) -> Result<(), WorkspaceStoreError> {
        self.validate_runtime_policy()?;
        let workspace = query_workspace_row(&self.connection)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        let path_matches = policy.path_matches(&workspace, layout.workspace_root());
        if !path_matches || workspace.root_fingerprint() != self.root_fingerprint {
            return Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch {
                stored_root: workspace.root().as_path().to_path_buf(),
                observed_root: layout.workspace_root().to_path_buf(),
                stored_fingerprint: workspace.root_fingerprint(),
                observed_fingerprint: self.root_fingerprint,
            });
        }
        workspace_root_binding::validate_row_matches_binding(
            &self.connection,
            &workspace,
            &self.root_binding,
        )?;
        if let ExistingOpenPolicy::Journal(binding) = policy {
            if workspace.id() != binding.workspace_id {
                return Err(
                    WorkspaceStoreError::WorkspaceJournalBindingWorkspaceMismatch {
                        expected: binding.workspace_id,
                        actual: workspace.id(),
                    },
                );
            }
            if workspace.location_id() != binding.location_id {
                return Err(WorkspaceStoreError::LocationBindingConflict {
                    stored: workspace.location_id(),
                    requested: binding.location_id,
                });
            }
            if workspace.revision() != binding.workspace_revision {
                return Err(WorkspaceStoreError::WorkspaceRevisionConflict {
                    expected: binding.workspace_revision,
                    actual: workspace.revision(),
                });
            }
        }
        let _recovery_lease = workspace_recovery::get(&self.connection, workspace.id())?;
        Ok(())
    }

    fn open_or_establish_with_timeout<C>(
        layout: &WorkspaceStateLayout,
        command: C,
        busy_timeout: Duration,
    ) -> Result<Self, WorkspaceStoreError>
    where
        C: Borrow<EstablishWorkspace>,
    {
        let command = command.borrow();
        if command.root().as_path() != layout.workspace_root() {
            return Err(WorkspaceStoreError::LayoutRootMismatch {
                layout_root: layout.workspace_root().to_path_buf(),
                command_root: command.root().as_path().to_path_buf(),
            });
        }
        let layout_binding = layout
            .root_binding()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        let layout_fingerprint = layout_binding.stable_fingerprint();
        if command.root_fingerprint() != layout_fingerprint {
            return Err(WorkspaceStoreError::LayoutFingerprintMismatch {
                expected: layout_fingerprint,
                observed: command.root_fingerprint(),
            });
        }
        let state_gate =
            WorkspaceStateSharedGate::acquire(layout.workspace_root(), layout_fingerprint)
                .map_err(WorkspaceStoreError::StateGate)?;
        path_to_bytes_bounded(command.root().as_path())?;

        let path = layout.database_path();
        let state_root = layout.state_root().to_path_buf();
        let state_root_identity = inspect_directory(&state_root)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| WorkspaceStoreError::MissingParent(path.clone()))?;
        fs::create_dir_all(parent).map_err(|source| WorkspaceStoreError::CreateParent {
            path: parent.to_path_buf(),
            source,
        })?;

        let database_before = inspect_regular_file(&path, true)?;
        let wal_path = sidecar_path(&path, "-wal");
        let shm_path = sidecar_path(&path, "-shm");
        let wal_before = inspect_regular_file(&wal_path, true)?;
        let shm_before = inspect_regular_file(&shm_path, true)?;
        if database_before.is_none() {
            if wal_before.is_some() {
                return Err(WorkspaceStoreError::DatabaseSidecarWithoutMain(wal_path));
            }
            if shm_before.is_some() {
                return Err(WorkspaceStoreError::DatabaseSidecarWithoutMain(shm_path));
            }
        }

        let flags = OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let connection = Connection::open_with_flags(&path, flags).map_err(|source| {
            WorkspaceStoreError::Open {
                path: path.clone(),
                source,
            }
        })?;
        let database_after = inspect_regular_file(&path, false)?.ok_or_else(|| {
            WorkspaceStoreError::DatabasePathInvariant {
                path: path.clone(),
                detail: "SQLite open returned without a regular database file",
            }
        })?;
        if let Some(expected) = database_before
            && expected != database_after
        {
            return Err(WorkspaceStoreError::DatabasePathChanged(path));
        }
        ensure_directory_identity(&state_root, state_root_identity)?;
        let mut store = Self {
            path,
            state_root,
            state_root_identity,
            workspace_root: layout.workspace_root().to_path_buf(),
            root_fingerprint: layout_fingerprint,
            root_binding: layout_binding,
            database_identity: database_after,
            wal_identity: wal_before,
            shm_identity: shm_before,
            connection,
            _state_gate: Some(state_gate),
            #[cfg(test)]
            batch_transaction_count: 0,
        };
        prepare_database(
            &mut store.connection,
            busy_timeout,
            true,
            &store.workspace_root,
            &store.root_binding,
        )?;

        store.capture_sidecar_identities()?;
        store.ensure_live_binding()?;
        store.validate_runtime_policy()?;
        let durable = store.establish_or_confirm(command)?;
        let _recovery_lease = workspace_recovery::get(&store.connection, durable.id())?;
        store.capture_sidecar_identities()?;
        store.ensure_live_binding()?;
        Ok(store)
    }

    /// Validate ownership, schema shape, identity and durability policy.
    pub fn health(&self) -> Result<WorkspaceStoreHealth, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        validate_owned_database(&self.connection)?;
        let policy = runtime_policy(&self.connection)?;
        validate_runtime_policy(&policy)?;
        let raw = query_workspace_row(&self.connection)?.ok_or_else(|| {
            WorkspaceStoreError::DamagedSchema {
                detail: "workspace identity row is missing".to_owned(),
            }
        })?;
        let workspace = decode_workspace(raw)?;
        workspace_root_binding::validate_row_matches_binding(
            &self.connection,
            &workspace,
            &self.root_binding,
        )?;
        let _recovery_lease = workspace_recovery::get(&self.connection, workspace.id())?;
        let health = WorkspaceStoreHealth {
            schema_version: schema_version(&self.connection)?,
            application_id: application_id(&self.connection)?,
            journal_mode: policy.journal_mode,
            foreign_keys_enabled: policy.foreign_keys_enabled,
            synchronous: policy.synchronous,
        };
        self.ensure_live_binding()?;
        Ok(health)
    }

    fn state_removal_blocker(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Option<WorkspaceStateRemovalBlocker>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let blocker = state_removal_blocker_for_connection(&self.connection, workspace_id)?;
        self.ensure_live_binding()?;
        Ok(blocker)
    }
}

/// Read the legacy removal blockers from a caller-owned connection.  Recovery
/// uses this same query set against its bounded read-only snapshot so the
/// ordinary removal contract and the owner-controlled binding transition do
/// not drift apart.
fn state_removal_blocker_for_connection(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> Result<Option<WorkspaceStateRemovalBlocker>, WorkspaceStoreError> {
    let blocker = state_removal_blocker_rows(connection, workspace_id)?;
    workspace_agent_migration::ensure_legacy_writes(connection)?;
    Ok(blocker)
}

fn state_removal_blocker_rows(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> Result<Option<WorkspaceStateRemovalBlocker>, WorkspaceStoreError> {
    let workspace = workspace_id.into_uuid().into_bytes();
    let open_activity: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM activities WHERE workspace_id = ?1 AND state = ?2)",
        params![
            workspace.as_slice(),
            encode_activity_state(ActivityState::Open),
        ],
        |row| row.get(0),
    )?;
    if open_activity {
        return Ok(Some(WorkspaceStateRemovalBlocker::OpenActivity));
    }
    let active_execution: bool = connection.query_row(
        "SELECT EXISTS(
                 SELECT 1 FROM executions
                 INNER JOIN activities USING(activity_id)
                 WHERE activities.workspace_id = ?1 AND executions.state IN (0, 1)
             )",
        params![workspace.as_slice()],
        |row| row.get(0),
    )?;
    if active_execution {
        return Ok(Some(WorkspaceStateRemovalBlocker::ActiveExecution));
    }
    let active_writer_lease: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM writer_leases WHERE workspace_id = ?1 AND state = 0)",
        params![workspace.as_slice()],
        |row| row.get(0),
    )?;
    if active_writer_lease {
        return Ok(Some(WorkspaceStateRemovalBlocker::ActiveWriterLease));
    }
    let maintenance_owned: bool = connection.query_row(
        "SELECT EXISTS(
                 SELECT 1 FROM recovery_maintenance
                 WHERE workspace_id = ?1 AND owner_runtime_instance_id IS NOT NULL
             )",
        params![workspace.as_slice()],
        |row| row.get(0),
    )?;
    Ok(maintenance_owned.then_some(WorkspaceStateRemovalBlocker::RecoveryMaintenanceLease))
}

impl WorkspaceStore {
    /// Return the durable Workspace projection.
    pub fn workspace(&self) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = query_workspace_row(&self.connection)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        self.ensure_live_binding()?;
        Ok(workspace)
    }

    /// Repository-style alias for workspace.
    pub fn get_workspace(&self) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        self.workspace()
    }

    pub fn get_agent_assignment(
        &self,
        id: forge_domain::AgentAssignmentId,
    ) -> Result<Option<forge_domain::RegisteredAgentAssignment>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self.connection.unchecked_transaction()?;
        let result = workspace_agent_assignments::get(&transaction, id)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        if result
            .as_ref()
            .is_some_and(|assignment| assignment.workspace_id() != workspace.id())
        {
            return Err(crate::AgentAssignmentStoreError::WorkspaceMismatch.into());
        }
        transaction.commit()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn offer_agent_assignment(
        &mut self,
        command: &forge_domain::OfferAgentAssignment,
        admitted_at: TimestampMillis,
    ) -> Result<forge_domain::RegisteredAgentAssignment, WorkspaceStoreError> {
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::offer(connection, command, admitted_at)
        })
    }

    /// Permanently seal one exact Activity/Assignment key as a trusted native operator.
    ///
    /// The returned snapshot observes the current global Assignment ID in the same
    /// IMMEDIATE transaction. `current_assignment == None` means `AbsentNowSealed`,
    /// not that the Assignment was never offered.
    pub fn seal_agent_assignment_offer_local(
        &mut self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        assignment_id: forge_domain::AgentAssignmentId,
        observed_at: TimestampMillis,
    ) -> Result<workspace_agent_assignments::AgentAssignmentOfferSealSnapshot, WorkspaceStoreError>
    {
        if self.workspace()?.id() != workspace_id {
            return Err(crate::AgentAssignmentStoreError::WorkspaceMismatch.into());
        }
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::seal_offer(
                connection,
                workspace_id,
                activity_id,
                assignment_id,
                None,
                observed_at,
            )
        })
    }

    /// Permanently seal one exact Activity/Assignment key under its current Coordinator.
    pub fn seal_agent_assignment_offer_authorized(
        &mut self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        assignment_id: forge_domain::AgentAssignmentId,
        actor: forge_domain::ActivityCoordinatorActor,
        observed_at: TimestampMillis,
    ) -> Result<workspace_agent_assignments::AgentAssignmentOfferSealSnapshot, WorkspaceStoreError>
    {
        if self.workspace()?.id() != workspace_id {
            return Err(crate::AgentAssignmentStoreError::WorkspaceMismatch.into());
        }
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::seal_offer(
                connection,
                workspace_id,
                activity_id,
                assignment_id,
                Some(actor),
                observed_at,
            )
        })
    }

    /// Read one exact seal. `None` means no seal row exists and proves nothing
    /// about current Assignment presence or future admission.
    pub fn get_agent_assignment_offer_seal_local(
        &self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        assignment_id: forge_domain::AgentAssignmentId,
    ) -> Result<
        Option<workspace_agent_assignments::AgentAssignmentOfferSealSnapshot>,
        WorkspaceStoreError,
    > {
        self.get_agent_assignment_offer_seal_with_authority(
            workspace_id,
            activity_id,
            assignment_id,
            None,
            TimestampMillis::new(0).map_err(|_| {
                WorkspaceStoreError::AgentAssignment(
                    crate::AgentAssignmentStoreError::CorruptRecord("offer_seal.read_time"),
                )
            })?,
        )
    }

    /// Read one exact seal under the current Coordinator authority.
    pub fn get_agent_assignment_offer_seal_authorized(
        &self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        assignment_id: forge_domain::AgentAssignmentId,
        actor: forge_domain::ActivityCoordinatorActor,
        observed_at: TimestampMillis,
    ) -> Result<
        Option<workspace_agent_assignments::AgentAssignmentOfferSealSnapshot>,
        WorkspaceStoreError,
    > {
        self.get_agent_assignment_offer_seal_with_authority(
            workspace_id,
            activity_id,
            assignment_id,
            Some(actor),
            observed_at,
        )
    }

    fn get_agent_assignment_offer_seal_with_authority(
        &self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        assignment_id: forge_domain::AgentAssignmentId,
        actor: Option<forge_domain::ActivityCoordinatorActor>,
        observed_at: TimestampMillis,
    ) -> Result<
        Option<workspace_agent_assignments::AgentAssignmentOfferSealSnapshot>,
        WorkspaceStoreError,
    > {
        self.ensure_live_binding()?;
        if self.workspace()?.id() != workspace_id {
            return Err(crate::AgentAssignmentStoreError::WorkspaceMismatch.into());
        }
        let result = workspace_agent_assignments::get_offer_seal(
            &self.connection,
            workspace_id,
            activity_id,
            assignment_id,
            actor,
            observed_at,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn list_agent_assignments_for_activity(
        &self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        target_agent_id: Option<forge_domain::AgentInstanceId>,
        limit: u32,
    ) -> Result<Vec<forge_domain::AgentAssignmentSummary>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self.connection.unchecked_transaction()?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        if workspace.id() != workspace_id {
            return Err(crate::AgentAssignmentStoreError::WorkspaceMismatch.into());
        }
        let result = workspace_agent_assignments::list_for_activity(
            &transaction,
            workspace_id,
            activity_id,
            target_agent_id,
            limit,
        )?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    pub fn claim_agent_assignment(
        &mut self,
        command: &forge_domain::ClaimAgentAssignment,
        admitted_at: TimestampMillis,
    ) -> Result<forge_domain::RegisteredAgentAssignment, WorkspaceStoreError> {
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::claim(connection, command, admitted_at)
        })
    }

    pub fn submit_agent_assignment(
        &mut self,
        command: &forge_domain::SubmitAgentAssignment,
        admitted_at: TimestampMillis,
    ) -> Result<forge_domain::RegisteredAgentAssignment, WorkspaceStoreError> {
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::submit(connection, command, admitted_at)
        })
    }

    pub fn accept_agent_assignment(
        &mut self,
        command: &forge_domain::ReviewAgentAssignment,
        admitted_at: TimestampMillis,
    ) -> Result<forge_domain::RegisteredAgentAssignment, WorkspaceStoreError> {
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::accept(connection, command, admitted_at)
        })
    }

    pub fn reject_agent_assignment(
        &mut self,
        command: &forge_domain::ReviewAgentAssignment,
        admitted_at: TimestampMillis,
    ) -> Result<forge_domain::RegisteredAgentAssignment, WorkspaceStoreError> {
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::reject(connection, command, admitted_at)
        })
    }

    pub fn cancel_agent_assignment(
        &mut self,
        command: &forge_domain::CancelAgentAssignment,
    ) -> Result<forge_domain::RegisteredAgentAssignment, WorkspaceStoreError> {
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::cancel(connection, command)
        })
    }

    pub fn acknowledge_agent_assignment_cancellation(
        &mut self,
        command: &forge_domain::AcknowledgeAgentAssignmentCancellation,
    ) -> Result<forge_domain::RegisteredAgentAssignment, WorkspaceStoreError> {
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::acknowledge_cancellation(connection, command)
        })
    }

    pub fn interrupt_agent_assignment(
        &mut self,
        command: &forge_domain::InterruptAgentAssignment,
    ) -> Result<forge_domain::RegisteredAgentAssignment, WorkspaceStoreError> {
        self.mutate_agent_assignment(|connection| {
            workspace_agent_assignments::interrupt(connection, command)
        })
    }

    fn mutate_agent_assignment<T, F>(&mut self, mutate: F) -> Result<T, WorkspaceStoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, crate::AgentAssignmentStoreError>,
    {
        self.ensure_live_binding()?;
        let result = mutate(&mut self.connection)?;
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(
                |source| WorkspaceStoreError::AgentAssignmentCommittedUnconfirmed {
                    source: Box::new(source),
                },
            )?;
        Ok(result)
    }

    /// Read the optional per-Workspace queue-capacity preference.
    ///
    /// A missing row remains `None`; reads never materialize the default.
    pub fn get_workspace_queue_settings(
        &self,
    ) -> Result<Option<RegisteredQueueSettings>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self.connection.unchecked_transaction()?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        let settings = workspace_queue_settings::get(&transaction, workspace.id())?;
        transaction.commit()?;
        self.ensure_live_binding()?;
        Ok(settings)
    }

    /// Replace the optional per-Workspace queue-capacity preference through an
    /// exact compare-and-swap revision fence. `None` inserts the first row;
    /// `Some(revision)` updates exactly that existing revision.
    pub fn replace_workspace_queue_settings(
        &mut self,
        settings: QueueSettings,
        expected_revision: Option<QueueSettingsRevision>,
        observed_at: TimestampMillis,
    ) -> Result<RegisteredQueueSettings, WorkspaceStoreError> {
        self.replace_workspace_queue_settings_with_hook(
            settings,
            expected_revision,
            observed_at,
            |_| {},
        )
    }

    fn replace_workspace_queue_settings_with_hook<F>(
        &mut self,
        settings: QueueSettings,
        expected_revision: Option<QueueSettingsRevision>,
        observed_at: TimestampMillis,
        after_commit: F,
    ) -> Result<RegisteredQueueSettings, WorkspaceStoreError>
    where
        F: FnOnce(&mut Self),
    {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        let registered = workspace_queue_settings::replace(
            &transaction,
            workspace.id(),
            settings,
            expected_revision,
            observed_at,
        )?;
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
        transaction.commit().map_err(|source| {
            WorkspaceStoreError::WorkspaceQueueSettingsCommittedUnconfirmed {
                source: Box::new(source.into()),
            }
        })?;
        after_commit(self);
        self.ensure_live_binding()
            .and_then(|()| self.capture_sidecar_identities())
            .and_then(|()| self.ensure_live_binding())
            .map_err(
                |source| WorkspaceStoreError::WorkspaceQueueSettingsCommittedUnconfirmed {
                    source: Box::new(source),
                },
            )?;
        Ok(registered)
    }

    /// Read only the optional queue preference from an existing Workspace
    /// state database. Historical v30/v31/v32 schemas are validated using
    /// their exact shape and return `None`; no schema migration or row insert
    /// occurs on this observational path.
    pub fn inspect_queue_settings_live_read_only(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<Option<RegisteredQueueSettings>, WorkspaceStoreError> {
        Self::inspect_metadata_live_read_only(layout, |connection, workspace_id, shape| {
            if shape.includes_queue_settings() {
                workspace_queue_settings::get(connection, workspace_id).map_err(Into::into)
            } else {
                Ok(None)
            }
        })
    }

    /// Read the current Workspace recovery-maintenance lease without opening
    /// a write-capable connection or consulting a historical schema's missing
    /// recovery table. This operation never migrates, initializes, or writes
    /// semantic rows. With an existing WAL/SHM pair SQLite may update shared
    /// memory read marks; source identities remain fenced. A missing pair uses
    /// the immutable no-sidecar path.
    pub fn inspect_recovery_maintenance_lease_live_read_only(
        layout: &ExistingWorkspaceStateLayout,
    ) -> Result<RecoveryMaintenanceLease, WorkspaceStoreError> {
        Self::inspect_metadata_live_read_only_with_recovery(
            layout,
            false,
            |connection, workspace_id, shape| {
                if shape != WorkspaceSchemaShape::Current {
                    return Err(WorkspaceStoreError::OutdatedSchema {
                        actual: shape.version(),
                        current: CURRENT_SCHEMA_VERSION,
                    });
                }
                workspace_recovery::get(connection, workspace_id).map_err(Into::into)
            },
        )
    }

    /// Discover unfinished cleanup without migration, inserts, or sidecar creation.
    pub fn inspect_pending_goal_deletions_live_read_only(
        layout: &ExistingWorkspaceStateLayout,
        limit: u32,
    ) -> Result<crate::GoalDeletionPendingInventory, WorkspaceStoreError> {
        if !(1..=32).contains(&limit) {
            return Err(
                workspace_goal_deletion::GoalDeletionStoreError::PendingCleanupLimitInvalid {
                    actual: limit,
                    maximum: 32,
                }
                .into(),
            );
        }
        Self::inspect_metadata_live_read_only(layout, |connection, workspace_id, shape| {
            if shape.includes_assignments_and_deletion() {
                workspace_goal_deletion::list_pending_cleanup(connection, workspace_id, limit)
                    .map_err(Into::into)
            } else {
                Ok(crate::GoalDeletionPendingInventory::default())
            }
        })
    }

    fn inspect_metadata_live_read_only<T, F>(
        layout: &ExistingWorkspaceStateLayout,
        read: F,
    ) -> Result<T, WorkspaceStoreError>
    where
        F: Fn(&Connection, WorkspaceId, WorkspaceSchemaShape) -> Result<T, WorkspaceStoreError>,
    {
        Self::inspect_metadata_live_read_only_with_recovery(layout, true, read)
    }

    fn inspect_metadata_live_read_only_with_recovery<T, F>(
        layout: &ExistingWorkspaceStateLayout,
        validate_recovery_lease: bool,
        read: F,
    ) -> Result<T, WorkspaceStoreError>
    where
        F: Fn(&Connection, WorkspaceId, WorkspaceSchemaShape) -> Result<T, WorkspaceStoreError>,
    {
        let root_fingerprint = layout
            .root_fingerprint()
            .map_err(|source| WorkspaceStoreError::LayoutFingerprintObservation { source })?;
        let _state_gate =
            WorkspaceStateSharedGate::acquire(layout.workspace_root(), root_fingerprint)
                .map_err(WorkspaceStoreError::StateGate)?;
        let database_path = layout.database_path();
        let mut last_retryable = None;
        for _ in 0..LIVE_IDENTITY_RETRY_LIMIT {
            match Self::inspect_metadata_live_read_only_once(layout, validate_recovery_lease, &read)
            {
                Ok(settings) => return Ok(settings),
                Err(error) if is_retryable_live_identity_error(&error, &database_path) => {
                    last_retryable = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(
            last_retryable.unwrap_or_else(|| WorkspaceStoreError::DatabasePathInvariant {
                path: database_path,
                detail: "live metadata retry budget was unexpectedly empty",
            }),
        )
    }

    fn inspect_metadata_live_read_only_once<T, F>(
        layout: &ExistingWorkspaceStateLayout,
        validate_recovery_lease: bool,
        read: &F,
    ) -> Result<T, WorkspaceStoreError>
    where
        F: Fn(&Connection, WorkspaceId, WorkspaceSchemaShape) -> Result<T, WorkspaceStoreError>,
    {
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
        let shape = read_only_schema_shape(ownership)?;

        validate_schema_shape_for_version(&transaction, shape)?;
        let workspace = query_workspace_row(&transaction)?
            .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)
            .and_then(decode_workspace)?;
        validate_existing_workspace_binding_for_shape(
            &transaction,
            &workspace,
            layout,
            &database.root_binding,
            shape,
        )?;
        if validate_recovery_lease {
            let _recovery_lease = workspace_recovery::get(&transaction, workspace.id())?;
        }
        let settings = read(&transaction, workspace.id(), shape)?;
        transaction.commit()?;
        database.ensure_live_observation()?;
        Ok(settings)
    }

    /// Read the durable Workspace recovery-maintenance lease.
    pub fn get_recovery_maintenance_lease(
        &self,
    ) -> Result<RecoveryMaintenanceLease, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let lease = workspace_recovery::get(&self.connection, workspace.id())?;
        self.ensure_live_binding()?;
        Ok(lease)
    }

    /// Claim or classify the Workspace recovery-maintenance lease.
    ///
    /// The decision and, for `Acquired`, the compare-and-swap are performed in
    /// one short IMMEDIATE transaction. `Busy` and `ClaimConflict` return an
    /// unchanged lease snapshot and do not update any semantic state.
    pub fn claim_recovery_maintenance_lease<C>(
        &mut self,
        command: C,
    ) -> Result<crate::RecoveryLeaseClaimResult, WorkspaceStoreError>
    where
        C: Borrow<ClaimRecoveryLease>,
    {
        self.claim_recovery_maintenance_lease_with_hook(command, |_| {})
    }

    /// Claim the Workspace recovery-maintenance lease with a runtime-owned
    /// observation sampled after the IMMEDIATE transaction has acquired its
    /// SQLite writer lock and immediately before the durable decision.
    ///
    /// The caller supplies only the bounded lease duration and identity.  The
    /// clock callback is deliberately typed as a Workspace-store result so a
    /// failed observation remains part of the persistence error provenance.
    /// It must be a bounded time-only observation; filesystem and network work
    /// do not belong inside the transaction callback.
    pub fn claim_recovery_maintenance_lease_with_clock<F>(
        &mut self,
        workspace_id: WorkspaceId,
        owner_id: RuntimeInstanceId,
        duration: RecoveryLeaseDurationMillis,
        clock: F,
    ) -> Result<crate::RecoveryLeaseClaimResult, WorkspaceStoreError>
    where
        F: FnOnce() -> Result<TimestampMillis, WorkspaceStoreError>,
    {
        self.claim_recovery_maintenance_lease_with_builder(
            move || {
                let observed_at = clock().map_err(|source| {
                    WorkspaceStoreError::RecoveryLeaseClockObservation {
                        source: Box::new(source),
                    }
                })?;
                ClaimRecoveryLease::new(workspace_id, owner_id, duration, observed_at).map_err(
                    |source| WorkspaceStoreError::RecoveryLeaseClockObservation {
                        source: Box::new(source),
                    },
                )
            },
            |_| {},
        )
    }

    fn claim_recovery_maintenance_lease_with_hook<C, F>(
        &mut self,
        command: C,
        after_commit: F,
    ) -> Result<crate::RecoveryLeaseClaimResult, WorkspaceStoreError>
    where
        C: Borrow<ClaimRecoveryLease>,
        F: FnOnce(&mut Self),
    {
        let command = *command.borrow();
        self.claim_recovery_maintenance_lease_with_builder(|| Ok(command), after_commit)
    }

    fn claim_recovery_maintenance_lease_with_builder<B, F>(
        &mut self,
        build_command: B,
        after_commit: F,
    ) -> Result<crate::RecoveryLeaseClaimResult, WorkspaceStoreError>
    where
        B: FnOnce() -> Result<ClaimRecoveryLease, WorkspaceStoreError>,
        F: FnOnce(&mut Self),
    {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let command = build_command()?;
        let result = workspace_recovery::claim(&transaction, &command)?;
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
        transaction.commit().map_err(|source| {
            if result.is_acquired() {
                WorkspaceStoreError::RecoveryMaintenanceLeaseCommittedUnconfirmed {
                    source: Box::new(source.into()),
                }
            } else {
                WorkspaceStoreError::Sqlite(source)
            }
        })?;
        after_commit(self);
        if result.is_acquired() {
            self.confirm_recovery_maintenance_lease_commit()?;
        } else {
            self.ensure_live_binding()?;
            self.capture_sidecar_identities()?;
            self.ensure_live_binding()?;
        }
        Ok(result)
    }

    /// Renew a recovery-maintenance lease through exact owner, epoch, and
    /// revision fencing.
    pub fn renew_recovery_maintenance_lease<C>(
        &mut self,
        command: C,
    ) -> Result<RecoveryMaintenanceLease, WorkspaceStoreError>
    where
        C: Borrow<RenewRecoveryLease>,
    {
        self.renew_recovery_maintenance_lease_with_hook(command, |_| {})
    }

    fn renew_recovery_maintenance_lease_with_hook<C, F>(
        &mut self,
        command: C,
        after_commit: F,
    ) -> Result<RecoveryMaintenanceLease, WorkspaceStoreError>
    where
        C: Borrow<RenewRecoveryLease>,
        F: FnOnce(&mut Self),
    {
        let command = command.borrow();
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let lease = workspace_recovery::renew(&transaction, command)?;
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
        transaction.commit().map_err(|source| {
            WorkspaceStoreError::RecoveryMaintenanceLeaseCommittedUnconfirmed {
                source: Box::new(source.into()),
            }
        })?;
        after_commit(self);
        self.confirm_recovery_maintenance_lease_commit()?;
        Ok(lease)
    }

    /// Release a recovery-maintenance lease through exact owner, epoch, and
    /// revision fencing.
    pub fn release_recovery_maintenance_lease<C>(
        &mut self,
        command: C,
    ) -> Result<RecoveryMaintenanceLease, WorkspaceStoreError>
    where
        C: Borrow<ReleaseRecoveryLease>,
    {
        self.release_recovery_maintenance_lease_with_hook(command, |_| {})
    }

    fn release_recovery_maintenance_lease_with_hook<C, F>(
        &mut self,
        command: C,
        after_commit: F,
    ) -> Result<RecoveryMaintenanceLease, WorkspaceStoreError>
    where
        C: Borrow<ReleaseRecoveryLease>,
        F: FnOnce(&mut Self),
    {
        let command = command.borrow();
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let lease = workspace_recovery::release(&transaction, command)?;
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
        transaction.commit().map_err(|source| {
            WorkspaceStoreError::RecoveryMaintenanceLeaseCommittedUnconfirmed {
                source: Box::new(source.into()),
            }
        })?;
        after_commit(self);
        self.confirm_recovery_maintenance_lease_commit()?;
        Ok(lease)
    }

    /// Read one bounded typed page while the exact source migration remains frozen.
    /// No destination transaction or external effect is held across this read.
    pub fn export_agent_operations(
        &self,
        migration_id: Uuid,
        cursor: crate::AgentOperationsExportCursor,
    ) -> Result<crate::AgentOperationsExportPage, WorkspaceStoreError> {
        let workspace = self.workspace()?.id();
        workspace_agent_migration::ensure_not_delegated(&self.connection)?;
        let page =
            workspace_agent_migration::export::export(&self.connection, migration_id, cursor)?;
        if page.workspace_id() != workspace {
            return Err(crate::AgentOperationsExportError::WorkspaceMismatch {
                expected: workspace,
                actual: page.workspace_id(),
            }
            .into());
        }
        self.ensure_live_binding()?;
        Ok(page)
    }

    /// Reserve only an effect identity; no active Agent or operational rows are created.
    pub fn reserve_agent_binding(
        &mut self,
        freeze: &crate::AgentOperationsFreeze,
        request: &crate::AgentBindingReservationRequest,
        observed_at: TimestampMillis,
    ) -> Result<crate::AgentBindingReservation, WorkspaceStoreError> {
        let workspace = self.workspace()?.id();
        if freeze.workspace_id() != workspace {
            return Err(crate::AgentOperationsMigrationError::WorkspaceMismatch {
                expected: workspace,
                actual: freeze.workspace_id(),
            }
            .into());
        }
        let result = workspace_agent_binding_reservations::reserve(
            &mut self.connection,
            freeze,
            request,
            observed_at,
        )
        .map_err(|error| {
            let unknown = matches!(
                error,
                crate::AgentBindingReservationError::CommitUnconfirmed { .. }
            );
            let source = WorkspaceStoreError::AgentBindingReservation(error);
            if unknown {
                WorkspaceStoreError::AgentBindingReservationCommittedUnconfirmed {
                    request_id: request.request_id(),
                    source: Box::new(source),
                }
            } else {
                source
            }
        })?;
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(
                |source| WorkspaceStoreError::AgentBindingReservationCommittedUnconfirmed {
                    request_id: request.request_id(),
                    source: Box::new(source),
                },
            )?;
        Ok(result)
    }

    /// Read the exact reserved identity after an uncertain response. This grants no effect authority.
    pub fn agent_binding_reservation(
        &self,
        request_id: Uuid,
    ) -> Result<Option<crate::AgentBindingReservation>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_agent_binding_reservations::get(&self.connection, request_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Seal the current frozen source migration to the exact verified
    /// destination manifest supplied by trusted Orchestration composition.
    pub fn delegate_agent_operations(
        &mut self,
        freeze: &crate::AgentOperationsFreeze,
        manifest_digest: [u8; 32],
        delegated_at: TimestampMillis,
    ) -> Result<crate::AgentOperationsDelegation, WorkspaceStoreError> {
        let workspace = self.workspace()?.id();
        if freeze.workspace_id() != workspace {
            return Err(crate::AgentOperationsDelegationError::WorkspaceMismatch {
                expected: workspace,
                actual: freeze.workspace_id(),
            }
            .into());
        }
        let result = workspace_agent_delegation::delegate(
            &mut self.connection,
            workspace,
            freeze,
            manifest_digest,
            delegated_at,
        )
        .map_err(|error| {
            let uncertain = matches!(
                error,
                crate::AgentOperationsDelegationError::CommitUnconfirmed { .. }
            );
            let source = WorkspaceStoreError::AgentOperationsDelegation(error);
            if uncertain {
                WorkspaceStoreError::AgentOperationsDelegationCommittedUnconfirmed {
                    migration_id: freeze.migration_id(),
                    source: Box::new(source),
                }
            } else {
                source
            }
        })?;
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(|source| {
                WorkspaceStoreError::AgentOperationsDelegationCommittedUnconfirmed {
                    migration_id: freeze.migration_id(),
                    source: Box::new(source),
                }
            })?;
        Ok(result)
    }

    /// Read the immutable source delegation seal for this Workspace.
    pub fn agent_operations_delegation(
        &self,
    ) -> Result<Option<crate::AgentOperationsDelegation>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?.id();
        let result = workspace_agent_delegation::get(&self.connection, workspace)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Activate one reserved binding through the trusted Orchestration
    /// composition boundary. The activation receipt and Agent insert commit
    /// together with an initial work-focus fact. This emits no presence,
    /// membership event, or inbox state.
    pub fn activate_agent_binding(
        &mut self,
        delegation: &crate::AgentOperationsDelegation,
        request: &crate::AgentBindingActivationRequest,
        activated_at: TimestampMillis,
    ) -> Result<crate::AgentBindingActivation, WorkspaceStoreError> {
        let workspace = self.workspace()?.id();
        if delegation.workspace_id() != workspace {
            return Err(crate::AgentOperationsDelegationError::WorkspaceMismatch {
                expected: workspace,
                actual: delegation.workspace_id(),
            }
            .into());
        }
        let result = workspace_agent_binding_activation::activate(
            &mut self.connection,
            delegation,
            request,
            activated_at,
        )
        .map_err(|error| {
            let uncertain = matches!(
                error,
                crate::AgentBindingActivationError::CommitUnconfirmed { .. }
            );
            let source = WorkspaceStoreError::AgentBindingActivation(error);
            if uncertain {
                WorkspaceStoreError::AgentBindingActivationCommittedUnconfirmed {
                    request_id: request.request_id(),
                    source: Box::new(source),
                }
            } else {
                source
            }
        })?;
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(
                |source| WorkspaceStoreError::AgentBindingActivationCommittedUnconfirmed {
                    request_id: request.request_id(),
                    source: Box::new(source),
                },
            )?;
        Ok(result)
    }

    /// Read one immutable binding activation receipt.
    pub fn agent_binding_activation(
        &self,
        request_id: Uuid,
    ) -> Result<Option<crate::AgentBindingActivation>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_agent_binding_activation::get(&self.connection, request_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Settle one exact invalid reserved binding without creating an Agent or
    /// activation effect. The rejection receipt is immutable and replayable.
    pub fn reject_agent_binding(
        &mut self,
        binding: &WorkspaceJournalBinding,
        request: &crate::AgentBindingRejectionStoreRequest,
    ) -> Result<crate::AgentBindingRejectionOperation, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        if binding.workspace_id() != request.request.workspace_id()
            || binding.recovery_history_digest() != request.request.binding_digest()
        {
            return Err(WorkspaceStoreError::AgentBindingRejection(
                crate::AgentBindingRejectionStoreError::Conflict("Workspace binding"),
            ));
        }
        let result = workspace_agent_binding_rejections::reject(&mut self.connection, request)
            .map_err(|error| {
                if matches!(
                    error,
                    crate::AgentBindingRejectionStoreError::CommitUnconfirmed(_)
                ) {
                    WorkspaceStoreError::AgentBindingRejectionCommittedUnconfirmed {
                        request_id: request.request.request_id(),
                        source: Box::new(WorkspaceStoreError::AgentBindingRejection(error)),
                    }
                } else {
                    WorkspaceStoreError::AgentBindingRejection(error)
                }
            })?;
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(
                |source| WorkspaceStoreError::AgentBindingRejectionCommittedUnconfirmed {
                    request_id: request.request.request_id(),
                    source: Box::new(source),
                },
            )?;
        Ok(result)
    }

    /// Read one immutable rejection receipt without resolving a fresh Session.
    pub fn agent_binding_rejection(
        &self,
        request_id: Uuid,
    ) -> Result<Option<crate::AgentBindingRejectionReceipt>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_agent_binding_rejections::get(&self.connection, request_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one bounded page of immutable Forge-owned effect facts for cross-service
    /// projection. The cursor is the last observed monotonically increasing sequence.
    pub fn effect_fact_outbox(
        &self,
        after: u64,
        limit: u32,
    ) -> Result<Vec<crate::EffectFactOutboxEntry>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace_id = self.workspace()?.id();
        let result =
            workspace_effect_fact_outbox::read(&self.connection, workspace_id, after, limit)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Append one terminal `DagSettled` outbox fact once `dag.settle` reaches `Applied`.
    ///
    /// # Errors
    /// Rejects foreign workspace identities, replay conflicts, and SQLite/sidecar write failures.
    pub fn append_dag_settled_effect_fact(
        &mut self,
        fact: &crate::DagSettledEffectFact,
    ) -> Result<(), WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let bound_workspace = self.workspace()?.id();
        if bound_workspace != fact.workspace_id() {
            return Err(
                crate::EffectFactOutboxError::CorruptRecord("effect_fact.workspace_id").into(),
            );
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        workspace_effect_fact_outbox::append_dag_settled(&transaction, fact)?;
        transaction.commit()?;
        self.capture_sidecar_identities()?;
        Ok(())
    }

    /// Atomically enqueue one terminal `DagRunSettled` outbox entry (`fact_kind = 6`)
    /// once a DAG run settlement reaches `Applied`.
    ///
    /// # Errors
    /// Rejects foreign workspace identities, replay conflicts, and SQLite/sidecar write failures.
    pub fn append_dag_run_settled_effect_fact(
        &mut self,
        fact: &crate::DagRunSettledEffectFact,
    ) -> Result<Option<crate::DagRunSettledOutboxEntry>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let bound_workspace = self.workspace()?.id();
        if bound_workspace != fact.workspace_id() {
            return Err(
                crate::EffectFactOutboxError::CorruptRecord("effect_fact.workspace_id").into(),
            );
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let entry = crate::dag_run_settled::enqueue_dag_run_settled(&transaction, fact)?;
        transaction.commit()?;
        self.capture_sidecar_identities()?;
        Ok(entry)
    }

    /// Read one bounded page of `DAG_RUN_SETTLED_KIND = 6` outbox entries for this Workspace.
    ///
    /// # Errors
    /// Rejects invalid cursors/bounds, missing/corrupt sidecars, and SQLite read failures.
    pub fn dag_run_settled_effect_facts(
        &self,
        after: u64,
        limit: u32,
    ) -> Result<Vec<crate::DagRunSettledOutboxEntry>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace_id = self.workspace()?.id();
        let entries = crate::dag_run_settled::query_dag_run_settled(
            &self.connection,
            workspace_id,
            after,
            limit,
        )?;
        self.ensure_live_binding()?;
        Ok(entries)
    }

    /// Read one bounded page of the durable semantic event stream. The cursor
    /// is the last observed monotonically increasing sequence; the result also
    /// exposes the durable high-water and retention-floor cursors. Pure read.
    pub fn semantic_events_page(
        &self,
        workspace_id: WorkspaceId,
        after: u64,
        limit: u32,
    ) -> Result<crate::SemanticEventPage, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let bound_workspace = self.workspace()?.id();
        if bound_workspace != workspace_id {
            return Err(WorkspaceStoreError::SemanticEventsWorkspaceMismatch {
                expected: bound_workspace,
                actual: workspace_id,
            });
        }
        let result = workspace_semantic_events::semantic_events_after(
            &self.connection,
            workspace_id,
            after,
            limit,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one consistent Workspace snapshot: the durable semantic cursor
    /// pair plus a bounded Goal/DAG current-state summary, composed inside a
    /// single read transaction. Pure read; never mutates state.
    pub fn semantic_snapshot(
        &self,
        goal_limit: u32,
    ) -> Result<crate::WorkspaceSemanticSnapshot, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace_id = self.workspace()?.id();
        let result = workspace_semantic_events::workspace_semantic_snapshot(
            &self.connection,
            workspace_id,
            goal_limit,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read the durable source-freeze operation after a retry or uncertain commit.
    pub fn agent_operations_freeze(
        &self,
        migration_id: Uuid,
    ) -> Result<Option<crate::AgentOperationsFreeze>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_agent_migration::get(&self.connection, migration_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Prepare the source side of an operational-state migration. This does not
    /// activate a destination or revoke accepted effects and their evidence.
    pub fn freeze_agent_operations(
        &mut self,
        request: &crate::AgentOperationsFreezeRequest,
    ) -> Result<crate::AgentOperationsFreeze, WorkspaceStoreError> {
        let workspace_id = self.workspace()?.id();
        let result = workspace_agent_migration::freeze(&mut self.connection, workspace_id, request)
            .map_err(map_agent_operations_migration_error)?;
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(|source| {
                WorkspaceStoreError::AgentOperationsMigrationCommittedUnconfirmed {
                    source: Box::new(source),
                }
            })?;
        Ok(result)
    }

    /// Release a source preparation before destination activation exists. Exact
    /// operation/revision read-back resolves retries without creating another freeze.
    pub fn release_agent_operations_freeze(
        &mut self,
        migration_id: Uuid,
        expected_revision: u64,
        observed_at: TimestampMillis,
    ) -> Result<crate::AgentOperationsFreeze, WorkspaceStoreError> {
        let workspace_id = self.workspace()?.id();
        let result = workspace_agent_migration::release(
            &mut self.connection,
            workspace_id,
            migration_id,
            expected_revision,
            observed_at,
        )
        .map_err(map_agent_operations_migration_error)?;
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(|source| {
                WorkspaceStoreError::AgentOperationsMigrationCommittedUnconfirmed {
                    source: Box::new(source),
                }
            })?;
        Ok(result)
    }

    /// Read bounded immutable participation events for one exact Activity.
    pub fn list_agent_events(
        &self,
        activity_id: forge_domain::ActivityId,
        limit: forge_domain::AgentEventListLimit,
    ) -> Result<Vec<forge_domain::AgentEvent>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let result = workspace_agent_events::list_events(
            &self.connection,
            workspace.id(),
            activity_id,
            limit,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read bounded inbox receipts for one exact Agent/session. This read is
    /// observational and never acknowledges a receipt.
    pub fn list_agent_inbox(
        &self,
        agent_id: forge_domain::AgentInstanceId,
        session_id: forge_domain::AgentSessionId,
        limit: forge_domain::AgentInboxListLimit,
    ) -> Result<Vec<forge_domain::InboxEntry>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let result = workspace_agent_events::list_inbox(
            &self.connection,
            workspace.id(),
            agent_id,
            session_id,
            limit.get(),
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one atomic bounded Activity participant/presence aggregate. The
    /// returned page is capped independently from the truthful participant and
    /// unread counts.
    pub fn list_agent_presence(
        &self,
        activity_id: forge_domain::ActivityId,
    ) -> Result<forge_domain::ActivityPresenceSnapshot, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let result =
            workspace_agent_events::list_presence(&self.connection, workspace.id(), activity_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one Agent instance by identity.
    pub fn get_agent(
        &self,
        agent_id: forge_domain::AgentInstanceId,
    ) -> Result<Option<forge_domain::RegisteredAgentInstance>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_agents::get(&self.connection, agent_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one durable Writer Lease by identity.
    pub fn get_writer_lease(
        &self,
        lease_id: forge_domain::WriterLeaseId,
    ) -> Result<Option<forge_domain::WriterLease>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_writer_leases::get(&self.connection, lease_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// List every unreleased Writer Lease for this exact Workspace.
    /// Expired leases remain present because expiry alone never transfers source authority.
    pub fn list_active_writer_leases(
        &self,
    ) -> Result<Vec<forge_domain::WriterLease>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let result = workspace_writer_leases::list_active(&self.connection, workspace.id())?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one deterministic bounded page of unreleased Writer Leases.
    pub fn list_active_writer_leases_page(
        &self,
        cursor: Option<forge_domain::WriterLeaseId>,
        limit: usize,
    ) -> Result<
        (
            Vec<forge_domain::WriterLease>,
            Option<forge_domain::WriterLeaseId>,
        ),
        WorkspaceStoreError,
    > {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let result = workspace_writer_leases::list_active_page(
            &self.connection,
            workspace.id(),
            cursor,
            limit,
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Acquire one path-scoped Writer Lease after exact Open Activity and Agent
    /// attachment checks. Durable Writer Lease authority is session/Agent
    /// based and does not compare it to the Activity heartbeat owner.
    pub fn acquire_writer_lease(
        &mut self,
        command: &forge_domain::AcquireWriterLease,
    ) -> Result<forge_domain::WriterLease, WorkspaceStoreError> {
        self.acquire_writer_lease_with_hook(command, |_| {})
    }

    fn acquire_writer_lease_with_hook<F>(
        &mut self,
        command: &forge_domain::AcquireWriterLease,
        after_commit: F,
    ) -> Result<forge_domain::WriterLease, WorkspaceStoreError>
    where
        F: FnOnce(&mut Self),
    {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        if command.workspace_id() != workspace.id() {
            return Err(WriterLeaseStoreError::WorkspaceMismatch.into());
        }
        let result = workspace_writer_leases::acquire(&mut self.connection, command)?;
        after_commit(self);
        self.confirm_writer_lease_commit()?;
        Ok(result)
    }

    /// Renew an existing Writer Lease through exact Agent/session and revision
    /// fencing.
    pub fn renew_writer_lease(
        &mut self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        command: forge_domain::RenewWriterLease,
    ) -> Result<forge_domain::WriterLease, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        if workspace_id != workspace.id() {
            return Err(WriterLeaseStoreError::WorkspaceMismatch.into());
        }
        let result = workspace_writer_leases::renew(
            &mut self.connection,
            command,
            workspace_id,
            activity_id,
        )?;
        self.confirm_writer_lease_commit()?;
        Ok(result)
    }

    /// Release one live Writer Lease through exact Agent/session and revision
    /// fencing.
    pub fn release_writer_lease(
        &mut self,
        workspace_id: WorkspaceId,
        activity_id: ActivityId,
        command: forge_domain::ReleaseWriterLease,
    ) -> Result<forge_domain::WriterLease, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        if workspace_id != workspace.id() {
            return Err(WriterLeaseStoreError::WorkspaceMismatch.into());
        }
        let result = workspace_writer_leases::release(
            &mut self.connection,
            command,
            workspace_id,
            activity_id,
        )?;
        self.confirm_writer_lease_commit()?;
        Ok(result)
    }

    /// Explicit recovery-only release for an expired/orphaned Writer Lease.
    /// This bypasses normal Agent/Activity liveness but preserves exact lease revision CAS.
    pub fn release_writer_lease_for_recovery(
        &mut self,
        lease_id: forge_domain::WriterLeaseId,
        expected_revision: forge_domain::WriterLeaseRevision,
        observed_at: TimestampMillis,
    ) -> Result<forge_domain::WriterLease, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_writer_leases::release_for_recovery(
            &mut self.connection,
            lease_id,
            expected_revision,
            observed_at,
        )?;
        self.confirm_writer_lease_commit()?;
        Ok(result)
    }

    fn confirm_writer_lease_commit(&mut self) -> Result<(), WorkspaceStoreError> {
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(
                |source| WorkspaceStoreError::WriterLeaseCommittedUnconfirmed {
                    source: Box::new(source),
                },
            )
    }

    fn confirm_recovery_maintenance_lease_commit(&mut self) -> Result<(), WorkspaceStoreError> {
        self.ensure_live_binding()
            .and_then(|()| self.capture_sidecar_identities())
            .and_then(|()| self.ensure_live_binding())
            .map_err(
                |source| WorkspaceStoreError::RecoveryMaintenanceLeaseCommittedUnconfirmed {
                    source: Box::new(source),
                },
            )
    }

    /// Read the current durable planning Coordinator for one Activity.
    pub fn get_activity_coordinator(
        &self,
        activity_id: forge_domain::ActivityId,
    ) -> Result<Option<forge_domain::ActivityCoordinatorBinding>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_coordinators::get(&self.connection, activity_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Claim planning authority for an Activity that has no Coordinator yet.
    pub fn claim_activity_coordinator(
        &mut self,
        command: forge_domain::ClaimActivityCoordinator,
        admitted_at: TimestampMillis,
    ) -> Result<forge_domain::ActivityCoordinatorBinding, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_coordinators::claim(&mut self.connection, command, admitted_at)?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Transfer planning authority through the current Coordinator revision fence.
    pub fn transfer_activity_coordinator(
        &mut self,
        command: forge_domain::TransferActivityCoordinator,
        admitted_at: TimestampMillis,
    ) -> Result<forge_domain::ActivityCoordinatorBinding, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_coordinators::transfer(&mut self.connection, command, admitted_at)?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Reconcile one Agent departure (detach or Coordinator handoff) after
    /// operations were delegated to Orchestration. The transaction writes only
    /// the effect/planning-plane facts the departure needs plus its immutable
    /// journal receipt; Left/Handoff participation events, presence, inbox
    /// receipts, and effect-outbox rows are never written here.
    pub fn reconcile_agent_departure(
        &mut self,
        delegation: &crate::AgentOperationsDelegation,
        request: &crate::AgentDepartureReconciliationRequest,
        admitted_at: TimestampMillis,
    ) -> Result<crate::AgentDepartureReconciliation, WorkspaceStoreError> {
        let workspace = self.workspace()?.id();
        if delegation.workspace_id() != workspace {
            return Err(crate::AgentDepartureReconciliationError::WorkspaceMismatch.into());
        }
        let request_id = request.request_id();
        let result = match request.command() {
            crate::AgentDepartureCommand::Detach(_) => {
                workspace_agent_departure_reconciliation::reconcile_detach(
                    &mut self.connection,
                    delegation,
                    request,
                )
            }
            crate::AgentDepartureCommand::Handoff(_) => {
                workspace_agent_departure_reconciliation::reconcile_handoff(
                    &mut self.connection,
                    delegation,
                    request,
                    admitted_at,
                )
            }
        }
        .map_err(|error| {
            let uncertain = matches!(
                error,
                crate::AgentDepartureReconciliationError::CommitUnconfirmed { .. }
            );
            let source = WorkspaceStoreError::AgentDepartureReconciliation(error);
            if uncertain {
                WorkspaceStoreError::AgentDepartureReconciliationReadbackRequired {
                    request_id,
                    source: Box::new(source),
                }
            } else {
                source
            }
        })?;
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(|source| {
                WorkspaceStoreError::AgentDepartureReconciliationReadbackRequired {
                    request_id,
                    source: Box::new(source),
                }
            })?;
        Ok(result)
    }

    /// Read one immutable Agent departure reconciliation receipt.
    pub fn agent_departure_reconciliation(
        &self,
        request_id: Uuid,
    ) -> Result<Option<crate::AgentDepartureReconciliation>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_agent_departure_reconciliation::get(&self.connection, request_id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Change an Agent's exact Goal/DAG/node focus through revision CAS.
    /// Persistence validates that the referenced Goal and current DAG/node
    /// still match; it never remaps a focus after a replan.
    pub fn set_agent_focus(
        &mut self,
        actor: ActivityCoordinatorActor,
        command: &forge_domain::SetAgentFocus,
        admitted_at: TimestampMillis,
    ) -> Result<forge_domain::RegisteredAgentInstance, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        if actor.activity_id() != command.activity_id() {
            return Err(AgentStoreError::ActivityAgentMismatch {
                expected: actor.activity_id(),
                actual: command.activity_id(),
            }
            .into());
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let _binding = workspace_coordinators::authorize_live_in_transaction(
            &transaction,
            actor,
            admitted_at,
        )?;
        let result = workspace_agents::set_focus_in_transaction(&transaction, command)?;
        transaction.commit()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Append one bounded public Agent work update.
    pub fn publish_agent_work_update(
        &mut self,
        update: &forge_domain::AgentWorkUpdate,
        session_id: forge_domain::AgentSessionId,
        principal: forge_domain::AuthenticatedPrincipal,
        admitted_at: TimestampMillis,
    ) -> Result<forge_domain::AgentWorkUpdate, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_agents::publish_work_update(
            &mut self.connection,
            update,
            session_id,
            principal,
            admitted_at,
        )?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// List Agent attachment projections for one exact Workspace/Activity.
    /// Activity lease/liveness is projected from the same `SQLite` snapshot and
    /// is never duplicated into an Agent heartbeat table.
    pub fn list_agent_attachments(
        &self,
        activity_id: Option<forge_domain::ActivityId>,
        now: TimestampMillis,
        limit: forge_domain::AgentListLimit,
    ) -> Result<Vec<forge_domain::AgentAttachmentProjection>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let result = workspace_agents::list_attachments(
            &self.connection,
            workspace.id(),
            activity_id,
            now,
            limit.get(),
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Read one bounded Agent context from one `SQLite` snapshot.
    pub fn get_agent_context(
        &self,
        agent_id: forge_domain::AgentInstanceId,
        activity_id: forge_domain::ActivityId,
        now: TimestampMillis,
        event_limit: forge_domain::AgentListLimit,
        update_limit: forge_domain::AgentListLimit,
    ) -> Result<Option<forge_domain::AgentContextProjection>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let workspace = self.workspace()?;
        let result = workspace_agents::get_context(
            &self.connection,
            workspace.id(),
            activity_id,
            agent_id,
            now,
            event_limit.get(),
            update_limit.get(),
        )?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Atomically commit one Coordinator-authorized DAG plan and record its
    /// replay ledger plus factual Coordinator planning history. Initial plans
    /// and successor replans share this authority; exact DAG head CAS remains
    /// in DAG persistence.
    pub fn commit_coordinator_dag_plan(
        &mut self,
        request: &forge_domain::AgentDagPlanRequest,
        admitted_at: TimestampMillis,
    ) -> Result<AgentDagPlanCommitResult, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_agent_dag::commit_plan(&mut self.connection, request, admitted_at)?;
        self.confirm_planning_commit()?;
        Ok(result)
    }

    /// Read one Diff Evidence record by its stable identity.
    pub fn get_diff(
        &self,
        id: DiffId,
    ) -> Result<Option<RegisteredDiffEvidence>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_diffs::get_by_id(&self.connection, id)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// List bounded Diff Evidence metadata for one Activity.
    pub fn list_diffs(
        &self,
        activity_id: ActivityId,
        limit: DiffListLimit,
    ) -> Result<Vec<RegisteredDiffEvidence>, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let result = workspace_diffs::list_by_activity(&self.connection, activity_id, limit)?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Load the bounded fixed-query Diff reference projection used by
    /// filesystem inventory Doctor composition.
    pub fn list_diff_doctor_references(&self) -> Result<DiffDoctorReport, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let report = workspace_diffs::doctor_references(&self.connection)?;
        self.ensure_live_binding()?;
        Ok(report)
    }

    /// Build a read-only, explicit keep-most-recent retention plan. This never
    /// changes metadata or artifacts.
    pub fn plan_diff_retention(
        &self,
        keep_recent: DiffRetentionKeepCount,
        limit: DiffRetentionPlanLimit,
    ) -> Result<DiffRetentionPlan, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let candidates =
            workspace_diffs::list_retention_candidates(&self.connection, keep_recent, limit)?;
        self.ensure_live_binding()?;
        Ok(DiffRetentionPlan::new(keep_recent, candidates))
    }

    /// Mark one Ready text Diff as `PurgePending` before artifact deletion.
    pub fn begin_diff_purge(
        &mut self,
        command: BeginDiffPurge,
    ) -> Result<DiffPurgeRecord, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = workspace_diffs::begin_purge(&transaction, command)?;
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
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    /// Tombstone one `PurgePending` Diff after its payload is confirmed absent.
    pub fn complete_diff_purge(
        &mut self,
        command: CompleteDiffPurge,
    ) -> Result<DiffPurgeRecord, WorkspaceStoreError> {
        self.ensure_live_binding()?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = workspace_diffs::complete_purge(&transaction, command)?;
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
        transaction.commit()?;
        self.ensure_live_binding()?;
        self.capture_sidecar_identities()?;
        self.ensure_live_binding()?;
        Ok(result)
    }

    #[cfg(test)]
    fn batch_transaction_count(&self) -> u64 {
        self.batch_transaction_count
    }

    fn ensure_live_binding(&self) -> Result<(), WorkspaceStoreError> {
        ensure_live_paths(WorkspaceLiveBinding {
            state_root: &self.state_root,
            state_root_identity: self.state_root_identity,
            workspace_root: &self.workspace_root,
            root_fingerprint: self.root_fingerprint,
            database_path: &self.path,
            database_identity: self.database_identity,
            wal_identity: self.wal_identity,
            shm_identity: self.shm_identity,
        })
    }

    fn capture_sidecar_identities(&mut self) -> Result<(), WorkspaceStoreError> {
        self.wal_identity = inspect_regular_file(&sidecar_path(&self.path, "-wal"), true)?;
        self.shm_identity = inspect_regular_file(&sidecar_path(&self.path, "-shm"), true)?;
        Ok(())
    }

    fn confirm_execution_journal_commit(&mut self) -> Result<(), WorkspaceStoreError> {
        self.ensure_live_binding()
            .and_then(|()| self.capture_sidecar_identities())
            .and_then(|()| self.ensure_live_binding())
            .map_err(
                |source| WorkspaceStoreError::ExecutionJournalCommittedUnconfirmed {
                    source: Box::new(source),
                },
            )
    }

    fn confirm_planning_commit(&mut self) -> Result<(), WorkspaceStoreError> {
        self.capture_sidecar_identities()
            .and_then(|()| self.ensure_live_binding())
            .map_err(|source| WorkspaceStoreError::PlanningCommittedUnconfirmed {
                source: Box::new(source),
            })
    }

    fn validate_runtime_policy(&self) -> Result<(), WorkspaceStoreError> {
        validate_runtime_policy(&runtime_policy(&self.connection)?)
    }

    fn establish_or_confirm(
        &mut self,
        command: &EstablishWorkspace,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        self.establish_or_confirm_expected(command, None)
    }

    fn establish_or_confirm_expected(
        &mut self,
        command: &EstablishWorkspace,
        expected: Option<&RegisteredWorkspace>,
    ) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(expected) = expected {
            let current = query_workspace_row(&transaction)?
                .map(decode_workspace)
                .transpose()?;
            if current.as_ref() != Some(expected) {
                return Err(WorkspaceStoreError::RelocationBlocked(
                    "Workspace snapshot changed",
                ));
            }
        }
        let Some(raw) = query_workspace_row(&transaction)? else {
            let inserted =
                insert_initial_workspace_in_transaction(&transaction, command, &self.root_binding)?;
            transaction.commit()?;
            return Ok(inserted);
        };

        let registered = decode_workspace(raw)?;
        if registered.location_id() != command.location_id() {
            return Err(WorkspaceStoreError::LocationBindingConflict {
                stored: registered.location_id(),
                requested: command.location_id(),
            });
        }

        let decision = decide_workspace_root(
            &registered,
            command.root().clone(),
            command.root_fingerprint(),
            command.observed_at(),
        )
        .map_err(map_root_decision_error)?;
        match decision {
            WorkspaceRootDecision::Confirmed => {
                workspace_root_binding::validate_row_matches_binding(
                    &transaction,
                    &registered,
                    &self.root_binding,
                )?;
                transaction.commit()?;
                Ok(registered)
            }
            WorkspaceRootDecision::Rebind {
                root,
                observed_at,
                next_revision,
            } => {
                workspace_root_binding::validate_row_matches_binding(
                    &transaction,
                    &registered,
                    &self.root_binding,
                )?;
                let root_bytes = path_to_bytes_bounded(root.as_path())?;
                let workspace_id = registered.id().into_uuid().into_bytes();
                let changed = transaction.execute(
                    "UPDATE workspace
                     SET root_path = ?1, updated_at_ms = ?2, revision = ?3
                     WHERE singleton = 1 AND workspace_id = ?4 AND revision = ?5",
                    params![
                        root_bytes,
                        observed_at.get(),
                        next_revision.get(),
                        workspace_id.as_slice(),
                        registered.revision().get(),
                    ],
                )?;
                if changed == 0 {
                    return Err(WorkspaceStoreError::WorkspaceRevisionConflict {
                        expected: registered.revision(),
                        actual: registered.revision(),
                    });
                }
                let updated = query_workspace_row(&transaction)?
                    .ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)?;
                let updated = decode_workspace(updated)?;
                transaction.commit()?;
                Ok(updated)
            }
        }
    }
}

fn insert_initial_workspace_in_transaction(
    transaction: &Transaction<'_>,
    command: &EstablishWorkspace,
    root_binding: &ObservedRootBinding,
) -> Result<RegisteredWorkspace, WorkspaceStoreError> {
    let id = command.id().into_uuid().into_bytes();
    let location_id = command.location_id().into_uuid().into_bytes();
    let root = path_to_bytes_bounded(command.root().as_path())?;
    let fingerprint = command.root_fingerprint().into_bytes();
    transaction.execute(
        "INSERT INTO workspace (
            singleton, workspace_id, location_id, root_path,
            root_fingerprint, created_at_ms, updated_at_ms, revision
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id.as_slice(),
            location_id.as_slice(),
            root,
            fingerprint.as_slice(),
            command.observed_at().get(),
            command.observed_at().get(),
            WorkspaceRevision::INITIAL.get(),
        ],
    )?;
    let inserted =
        query_workspace_row(transaction)?.ok_or(WorkspaceStoreError::WorkspaceIdentityMissing)?;
    let inserted = decode_workspace(inserted)?;
    workspace_root_binding::insert_binding(transaction, inserted.id(), root_binding)?;
    let _ = workspace_recovery::insert_released(transaction, inserted.id(), command.observed_at())?;
    Ok(inserted)
}

fn ensure_database_identity(
    path: &Path,
    expected: FileIdentity,
) -> Result<(), WorkspaceStoreError> {
    let observed = inspect_regular_file(path, false)?.ok_or_else(|| {
        WorkspaceStoreError::DatabasePathInvariant {
            path: path.to_path_buf(),
            detail: "database file disappeared",
        }
    })?;
    if observed != expected {
        return Err(WorkspaceStoreError::DatabasePathChanged(path.to_path_buf()));
    }
    Ok(())
}

fn ensure_sidecar_identities(
    wal_path: &Path,
    expected_wal: Option<FileIdentity>,
    shm_path: &Path,
    expected_shm: Option<FileIdentity>,
) -> Result<(), WorkspaceStoreError> {
    for (path, expected) in [(wal_path, expected_wal), (shm_path, expected_shm)] {
        let observed = inspect_regular_file(path, true)?;
        if observed != expected {
            return Err(WorkspaceStoreError::DatabasePathChanged(path.to_path_buf()));
        }
    }
    Ok(())
}

fn is_retryable_live_identity_error(error: &WorkspaceStoreError, database: &Path) -> bool {
    match error {
        WorkspaceStoreError::DatabaseSidecarPairMismatch { .. } => true,
        WorkspaceStoreError::DatabasePathChanged(path) => {
            path == &sidecar_path(database, "-wal") || path == &sidecar_path(database, "-shm")
        }
        _ => false,
    }
}

fn validate_existing_workspace_binding(
    workspace: &RegisteredWorkspace,
    layout: &ExistingWorkspaceStateLayout,
    root_fingerprint: WorkspaceRootFingerprint,
) -> Result<(), WorkspaceStoreError> {
    if workspace.root().as_path() != layout.workspace_root()
        || workspace.root_fingerprint() != root_fingerprint
    {
        return Err(WorkspaceStoreError::ExistingWorkspaceBindingMismatch {
            stored_root: workspace.root().as_path().to_path_buf(),
            observed_root: layout.workspace_root().to_path_buf(),
            stored_fingerprint: workspace.root_fingerprint(),
            observed_fingerprint: root_fingerprint,
        });
    }
    Ok(())
}

fn validate_existing_workspace_binding_for_shape(
    connection: &Connection,
    workspace: &RegisteredWorkspace,
    layout: &ExistingWorkspaceStateLayout,
    root_binding: &ObservedRootBinding,
    shape: WorkspaceSchemaShape,
) -> Result<(), WorkspaceStoreError> {
    match shape {
        WorkspaceSchemaShape::Current => {
            validate_existing_workspace_binding(
                workspace,
                layout,
                root_binding.stable_fingerprint(),
            )?;
            workspace_root_binding::validate_row_matches_binding(
                connection,
                workspace,
                root_binding,
            )
        }
        WorkspaceSchemaShape::Legacy { .. } => validate_existing_workspace_binding(
            workspace,
            layout,
            root_binding.legacy_fingerprint(),
        ),
    }
}

fn validate_activity_successor_predecessor(
    transaction: &Transaction<'_>,
    workspace: &RegisteredWorkspace,
    command: &forge_domain::CreateActivitySuccessor,
) -> Result<RegisteredActivity, WorkspaceStoreError> {
    let predecessor = query_activity_row(transaction, command.predecessor_activity_id())?
        .ok_or(WorkspaceStoreError::ActivityNotFound(
            command.predecessor_activity_id(),
        ))
        .and_then(|raw| decode_activity(&raw))?;
    validate_activity_workspace(&predecessor, workspace.id())?;
    if predecessor.revision() != command.predecessor_activity_revision() {
        return Err(WorkspaceStoreError::ActivityRevisionConflict {
            id: predecessor.id(),
            expected: command.predecessor_activity_revision(),
            actual: predecessor.revision(),
        });
    }
    if !matches!(
        predecessor.state(),
        ActivityState::Closed | ActivityState::Interrupted
    ) {
        return Err(
            WorkspaceStoreError::ActivitySuccessorPredecessorNotTerminal {
                id: predecessor.id(),
                state: predecessor.state(),
            },
        );
    }
    Ok(predecessor)
}

fn replay_activity_successor(
    transaction: &Transaction<'_>,
    workspace: &RegisteredWorkspace,
    predecessor: &RegisteredActivity,
    command: &forge_domain::CreateActivitySuccessor,
) -> Result<Option<(ActivitySuccessor, RegisteredActivity)>, WorkspaceStoreError> {
    let Some(existing) =
        workspace_activity_successors::get_by_predecessor(transaction, predecessor.id())?
    else {
        return Ok(None);
    };
    if existing.workspace_id() != workspace.id()
        || existing.predecessor_activity_id() != predecessor.id()
        || existing.predecessor_activity_revision() != predecessor.revision()
        || existing.created_at().get() < predecessor.updated_at().get()
    {
        return Err(WorkspaceStoreError::ActivitySuccessorCorrupt(
            predecessor.id(),
        ));
    }
    if existing.successor_activity_id() != command.successor_activity_id() {
        return Err(WorkspaceStoreError::ActivitySuccessorConflict {
            predecessor: predecessor.id(),
            existing_successor: existing.successor_activity_id(),
            requested_successor: command.successor_activity_id(),
        });
    }
    let successor_raw = query_activity_row(transaction, existing.successor_activity_id())?.ok_or(
        WorkspaceStoreError::ActivityNotFound(existing.successor_activity_id()),
    )?;
    let successor = decode_activity(&successor_raw)?;
    validate_activity_workspace(&successor, workspace.id())?;
    if successor.id() != existing.successor_activity_id()
        || successor.created_at() != existing.created_at()
    {
        return Err(WorkspaceStoreError::ActivitySuccessorCorrupt(
            predecessor.id(),
        ));
    }
    Ok(Some((existing, successor)))
}

fn create_activity_successor_in_transaction(
    transaction: &Transaction<'_>,
    workspace: &RegisteredWorkspace,
    predecessor: &RegisteredActivity,
    command: &forge_domain::CreateActivitySuccessor,
) -> Result<(ActivitySuccessor, RegisteredActivity), WorkspaceStoreError> {
    if command.observed_at().get() < predecessor.updated_at().get() {
        return Err(WorkspaceStoreError::ActivitySuccessorTimestampOrder {
            predecessor: predecessor.id(),
            predecessor_updated_at: predecessor.updated_at(),
            observed_at: command.observed_at(),
        });
    }
    if query_activity_row(transaction, command.successor_activity_id())?.is_some() {
        return Err(WorkspaceStoreError::ActivitySuccessorTargetAlreadyExists(
            command.successor_activity_id(),
        ));
    }
    insert_open_activity(
        transaction,
        workspace,
        command.successor_activity_id(),
        command.observed_at(),
    )?;
    let successor_raw = query_activity_row(transaction, command.successor_activity_id())?.ok_or(
        WorkspaceStoreError::ActivityNotFound(command.successor_activity_id()),
    )?;
    let successor = decode_activity(&successor_raw)?;
    let relation = ActivitySuccessor::from_parts(
        workspace.id(),
        predecessor.id(),
        predecessor.revision(),
        successor.id(),
        command.initiating_session_id(),
        command.runtime_instance_id(),
        command.observed_at(),
    )
    .map_err(ActivitySuccessorStoreError::Domain)?;
    workspace_activity_successors::insert_in_transaction(transaction, relation)?;
    let persisted =
        workspace_activity_successors::get_by_predecessor(transaction, predecessor.id())?.ok_or(
            WorkspaceStoreError::ActivitySuccessorMissing(predecessor.id()),
        )?;
    Ok((persisted, successor))
}

fn insert_open_activity(
    transaction: &Transaction<'_>,
    workspace: &RegisteredWorkspace,
    activity_id: ActivityId,
    observed_at: TimestampMillis,
) -> Result<(), WorkspaceStoreError> {
    let activity_id_bytes = activity_id.into_uuid().into_bytes();
    let workspace_id_bytes = workspace.id().into_uuid().into_bytes();
    transaction.execute(
        "INSERT INTO activities (
            activity_id, workspace_id, state, created_at_ms, updated_at_ms, revision,
            lease_owner_id, lease_until_ms, lease_revision
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, ?7)",
        params![
            activity_id_bytes.as_slice(),
            workspace_id_bytes.as_slice(),
            encode_activity_state(ActivityState::Open),
            observed_at.get(),
            observed_at.get(),
            ActivityRevision::INITIAL.get(),
            ActivityLeaseRevision::INITIAL.get(),
        ],
    )?;
    Ok(())
}

fn insert_bootstrapped_activity(
    transaction: &Transaction<'_>,
    workspace: &RegisteredWorkspace,
    command: &BootstrapActivity,
) -> Result<RegisteredActivity, WorkspaceStoreError> {
    let activity_id = command.id().into_uuid().into_bytes();
    let workspace_id = workspace.id().into_uuid().into_bytes();
    let owner = command.owner_id().into_uuid().into_bytes();
    transaction.execute(
        "INSERT INTO activities (
            activity_id, workspace_id, state, created_at_ms, updated_at_ms,
            revision, lease_owner_id, lease_until_ms, lease_revision
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            activity_id.as_slice(),
            workspace_id.as_slice(),
            encode_activity_state(ActivityState::Open),
            command.observed_at().get(),
            command.observed_at().get(),
            ActivityRevision::INITIAL.get(),
            owner.as_slice(),
            command.lease_until().get(),
            ActivityLeaseRevision::INITIAL.get(),
        ],
    )?;
    let raw = query_activity_row(transaction, command.id())?
        .ok_or(WorkspaceStoreError::ActivityNotFound(command.id()))?;
    decode_activity(&raw)
}

fn resume_released_activity(
    transaction: &Transaction<'_>,
    existing: &RegisteredActivity,
    command: &BootstrapActivity,
) -> Result<RegisteredActivity, WorkspaceStoreError> {
    let next_lease_revision = existing.lease_revision().checked_next().map_err(|_| {
        WorkspaceStoreError::ActivityLeaseRevisionOverflow {
            id: command.id(),
            current: existing.lease_revision(),
        }
    })?;
    let owner = command.owner_id().into_uuid().into_bytes();
    let id = command.id().into_uuid().into_bytes();
    let changed = transaction.execute(
        "UPDATE activities
         SET lease_owner_id = ?1, lease_until_ms = ?2, lease_revision = ?3
         WHERE activity_id = ?4 AND state = ?5
           AND lease_owner_id IS NULL AND lease_until_ms IS NULL
           AND lease_revision = ?6",
        params![
            owner.as_slice(),
            command.lease_until().get(),
            next_lease_revision.get(),
            id.as_slice(),
            encode_activity_state(ActivityState::Open),
            existing.lease_revision().get(),
        ],
    )?;
    if changed == 0 {
        return Err(WorkspaceStoreError::LeaseRevisionConflict {
            id: command.id(),
            expected: existing.lease_revision(),
            actual: existing.lease_revision(),
        });
    }
    let raw = query_activity_row(transaction, command.id())?
        .ok_or(WorkspaceStoreError::ActivityNotFound(command.id()))?;
    decode_activity(&raw)
}

#[derive(Debug, Clone, Copy)]
struct WorkspaceLiveBinding<'a> {
    state_root: &'a Path,
    state_root_identity: DirectoryIdentity,
    workspace_root: &'a Path,
    root_fingerprint: WorkspaceRootFingerprint,
    database_path: &'a Path,
    database_identity: FileIdentity,
    wal_identity: Option<FileIdentity>,
    shm_identity: Option<FileIdentity>,
}

fn ensure_live_paths(binding: WorkspaceLiveBinding<'_>) -> Result<(), WorkspaceStoreError> {
    ensure_directory_identity(binding.state_root, binding.state_root_identity)?;
    let observed_root = observe_root_fingerprint(binding.workspace_root)?;
    if observed_root != binding.root_fingerprint {
        return Err(WorkspaceStoreError::WorkspaceRootFingerprintChanged {
            expected: binding.root_fingerprint,
            observed: observed_root,
        });
    }
    let observed_database =
        inspect_regular_file(binding.database_path, false)?.ok_or_else(|| {
            WorkspaceStoreError::DatabasePathInvariant {
                path: binding.database_path.to_path_buf(),
                detail: "database file disappeared",
            }
        })?;
    if observed_database != binding.database_identity {
        return Err(WorkspaceStoreError::DatabasePathChanged(
            binding.database_path.to_path_buf(),
        ));
    }
    for (path, expected) in [
        (
            sidecar_path(binding.database_path, "-wal"),
            binding.wal_identity,
        ),
        (
            sidecar_path(binding.database_path, "-shm"),
            binding.shm_identity,
        ),
    ] {
        let observed = inspect_regular_file(&path, true)?;
        if let (Some(expected), Some(observed)) = (expected, observed)
            && expected != observed
        {
            return Err(WorkspaceStoreError::DatabasePathChanged(path));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
