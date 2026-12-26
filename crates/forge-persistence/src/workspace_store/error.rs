use super::{
    ActivityId, ActivityLeaseRevision, ActivityRevision, ActivityState,
    ActivitySuccessorStoreError, AgentDagStoreError, AgentEventStoreError, AgentStoreError,
    ApprovalStoreError, CoordinatorStoreError, DiffStoreError, Error,
    EvaluationEvidenceMutationIdentity, ExecutionStoreError, GoalStoreError, LocationId, PathBuf,
    RecoveryStoreError, RuntimeInstanceId, StateLayoutError, TimestampMillis, Uuid,
    VerificationStoreError, WorkspaceId, WorkspaceQueueSettingsStoreError, WorkspaceRevision,
    WorkspaceRootFingerprint, WorkspaceStateGateError, WorkspaceStateRemovalBlocker,
    WriterLeaseStoreError, io, workspace_goal_deletion,
};

#[derive(Debug, Error)]
pub enum WorkspaceStoreError {
    #[error("Workspace relocation blocked: {0}")]
    RelocationBlocked(&'static str),
    #[error(transparent)]
    RecoveryRun(#[from] crate::workspace_recovery_runs::RecoveryRunStoreError),

    #[error(transparent)]
    AgentBindingReservation(#[from] crate::AgentBindingReservationError),
    #[error("Agent binding reservation {request_id} commit requires durable readback")]
    AgentBindingReservationCommittedUnconfirmed {
        request_id: Uuid,
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error(transparent)]
    AgentOperationsDelegation(#[from] crate::AgentOperationsDelegationError),
    #[error("Agent operations delegation {migration_id} commit requires durable readback")]
    AgentOperationsDelegationCommittedUnconfirmed {
        migration_id: Uuid,
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error(transparent)]
    AgentBindingActivation(#[from] crate::AgentBindingActivationError),
    #[error(transparent)]
    AgentBindingRejection(#[from] crate::AgentBindingRejectionStoreError),
    #[error("Agent binding rejection {request_id} commit requires durable readback")]
    AgentBindingRejectionCommittedUnconfirmed {
        request_id: Uuid,
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error(transparent)]
    AgentDepartureReconciliation(#[from] crate::AgentDepartureReconciliationError),
    #[error("Agent departure reconciliation {request_id} commit requires durable readback")]
    AgentDepartureReconciliationReadbackRequired {
        request_id: Uuid,
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error("Agent binding activation {request_id} commit requires durable readback")]
    AgentBindingActivationCommittedUnconfirmed {
        request_id: Uuid,
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error(transparent)]
    EffectFactOutbox(#[from] crate::EffectFactOutboxError),
    #[error(transparent)]
    SemanticEvents(#[from] crate::SemanticEventError),
    #[error("semantic events requested for Workspace {actual}; the bound Workspace is {expected}")]
    SemanticEventsWorkspaceMismatch {
        expected: WorkspaceId,
        actual: WorkspaceId,
    },
    #[error(transparent)]
    AdmissionEnvelope(#[from] crate::workspace_admission_envelopes::AdmissionEnvelopeError),
    #[error(transparent)]
    AgentOperationsExport(#[from] crate::AgentOperationsExportError),
    #[error(
        "Agent operations freeze committed, but its live binding could not be confirmed; read the same migration identity"
    )]
    AgentOperationsMigrationCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error(transparent)]
    AgentOperationsMigration(#[from] crate::AgentOperationsMigrationError),
    #[error("Writer Lease committed, but its live binding could not be confirmed")]
    WriterLeaseCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error("Goal deletion committed, but its live binding could not be confirmed")]
    GoalDeletionCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error("planning committed, but its live binding could not be confirmed")]
    PlanningCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error("Agent assignment committed, but its live binding could not be confirmed")]
    AgentAssignmentCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error(
        "evaluation source mutation {identity:?} may have committed; exact readback is required"
    )]
    EvaluationEvidenceCommittedUnconfirmed {
        identity: EvaluationEvidenceMutationIdentity,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
    #[error("evaluation source evidence persistence failed")]
    EvaluationEvidence(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
    #[error(transparent)]
    HomeTransfer(#[from] crate::HomeTransferStoreError),
    #[error("Home-transfer source preparation {preparation_id} requires durable readback")]
    HomeTransferReadbackRequired {
        preparation_id: Uuid,
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error(transparent)]
    AgentAssignment(#[from] crate::AgentAssignmentStoreError),
    #[error(transparent)]
    GoalDeletion(#[from] workspace_goal_deletion::GoalDeletionStoreError),
    #[error("Workspace queue preference committed, but its live binding could not be confirmed")]
    WorkspaceQueueSettingsCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error("recovery-maintenance lease committed, but its live binding could not be confirmed")]
    RecoveryMaintenanceLeaseCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error("recovery lease clock or command observation failed")]
    RecoveryLeaseClockObservation {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
    #[error("recovery classification original Workspace binding changed")]
    RecoveryClassificationBindingConflict,
    #[error("recovery classification may have committed; exact readback is required")]
    RecoveryClassificationCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error("recovery classification rollback could not be confirmed")]
    RecoveryClassificationRollbackUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
        rollback: rusqlite::Error,
    },
    #[error("execution journal committed, but its live binding could not be confirmed")]
    ExecutionJournalCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error("approval cleanup commit requires exact target readback")]
    ApprovalCleanupCommittedUnconfirmed {
        #[source]
        source: Box<WorkspaceStoreError>,
    },
    #[error(transparent)]
    StateGate(#[from] WorkspaceStateGateError),
    #[error("Workspace state belongs to Location {actual}, not requested Location {expected}")]
    StateRemovalLocationMismatch {
        expected: LocationId,
        actual: LocationId,
    },
    #[error("Workspace state removal is blocked by durable {0:?}")]
    StateRemovalBlocked(WorkspaceStateRemovalBlocker),
    #[error("Workspace state database path has no parent directory: {0}")]
    MissingParent(PathBuf),
    #[error("failed to create Workspace state database parent directory {path}")]
    CreateParent {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace state database is missing: {0}")]
    MissingDatabase(PathBuf),
    #[error("Workspace state database is fresh and has not been established")]
    FreshDatabase,
    #[error("Workspace Doctor snapshot is {actual} bytes; maximum is {maximum}")]
    DoctorSnapshotTooLarge { actual: u64, maximum: u64 },
    #[error("failed to open Workspace state database {path}")]
    Open {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Diff(#[from] DiffStoreError),
    #[error(transparent)]
    Execution(#[from] ExecutionStoreError),
    #[error(transparent)]
    Verification(#[from] VerificationStoreError),
    #[error(transparent)]
    Approval(#[from] ApprovalStoreError),
    #[error(transparent)]
    Goal(#[from] GoalStoreError),
    #[error(transparent)]
    GoalMutation(#[from] crate::GoalMutationStoreError),
    #[error(transparent)]
    Dag(#[from] crate::DagStoreError),
    #[error(transparent)]
    DagNodeEvidence(#[from] crate::DagNodeEvidenceError),
    #[error(transparent)]
    Recovery(#[from] RecoveryStoreError),
    #[error(transparent)]
    Agent(#[from] AgentStoreError),
    #[error(transparent)]
    AgentEvents(#[from] AgentEventStoreError),
    #[error(transparent)]
    WriterLease(#[from] WriterLeaseStoreError),
    #[error(transparent)]
    Coordinator(#[from] CoordinatorStoreError),
    #[error(transparent)]
    AgentDag(#[from] AgentDagStoreError),
    #[error(transparent)]
    ActivitySuccessor(#[from] ActivitySuccessorStoreError),
    #[error(transparent)]
    WorkspaceQueueSettings(#[from] WorkspaceQueueSettingsStoreError),
    #[error("Workspace database has application id {actual:#x}; expected {expected:#x}")]
    DatabaseOwnershipMismatch { actual: i64, expected: i64 },
    #[error("Workspace database is non-empty but has no Forge ownership marker")]
    UnownedDatabase,
    #[error("Workspace schema is damaged: {detail}")]
    DamagedSchema { detail: String },
    #[error(
        "Workspace schema version {actual} is newer than supported version {maximum_supported}"
    )]
    UnsupportedSchemaVersion { actual: i64, maximum_supported: i64 },
    #[error(
        "Workspace schema version {actual} is outdated; current supported version is {current}"
    )]
    OutdatedSchema { actual: i64, current: i64 },
    #[error(
        "Workspace schema version {actual} is unsupported for read-only inspection; maximum is {maximum_supported}"
    )]
    UnsupportedForReadOnly { actual: i64, maximum_supported: i64 },
    #[error("Workspace {object} SQL is {actual} bytes; maximum is {maximum}")]
    SchemaSqlTooLarge {
        object: &'static str,
        actual: usize,
        maximum: usize,
    },
    #[error("Workspace {object} metadata has {actual} rows/bytes; maximum is {maximum}")]
    SchemaMetadataTooLarge {
        object: &'static str,
        actual: usize,
        maximum: usize,
    },
    #[error("persisted Workspace field {field} is {actual} bytes; maximum is {maximum}")]
    PersistedFieldTooLarge {
        field: &'static str,
        actual: usize,
        maximum: usize,
    },
    #[error("persisted Workspace field {field} has {actual} bytes; expected exactly {expected}")]
    PersistedFieldLengthInvalid {
        field: &'static str,
        actual: usize,
        expected: usize,
    },
    #[error("input Workspace root is {actual} bytes; maximum is {maximum}")]
    InputRootTooLarge { actual: usize, maximum: usize },
    #[error("Workspace database path is a symbolic link: {0}")]
    DatabasePathSymlink(PathBuf),
    #[error("Workspace database path is not a regular file: {0}")]
    DatabasePathNotRegular(PathBuf),
    #[error("Workspace database path has {links} hard links: {path}")]
    DatabasePathHardlink { path: PathBuf, links: u64 },
    #[error("failed to inspect Workspace database path {path}: {source}")]
    DatabasePathMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace database path invariant failed for {path}: {detail}")]
    DatabasePathInvariant { path: PathBuf, detail: &'static str },
    #[error("read-only Doctor snapshot {operation} failed for {path}: {source}")]
    DoctorSnapshotIo {
        operation: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace database sidecar exists without its main database: {0}")]
    DatabaseSidecarWithoutMain(PathBuf),
    #[error("Workspace database WAL/SHM sidecars are incomplete: WAL {wal}, SHM {shm}")]
    DatabaseSidecarPairMismatch { wal: PathBuf, shm: PathBuf },
    #[error(
        "Workspace database has an active WAL; read-only inspection requires a quiescent database"
    )]
    ReadOnlyWalActive { wal: PathBuf, shm: PathBuf },
    #[error("Workspace database path identity changed: {0}")]
    DatabasePathChanged(PathBuf),
    #[error("Workspace state root is a symbolic link: {0}")]
    StateRootSymlink(PathBuf),
    #[error("Workspace state root is not a directory: {0}")]
    StateRootNotDirectory(PathBuf),
    #[error("failed to inspect Workspace state root {path}: {source}")]
    StateRootMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace state root physical identity changed: {0}")]
    StateRootChanged(PathBuf),
    #[error("Workspace root is a symbolic link: {0}")]
    WorkspaceRootSymlink(PathBuf),
    #[error("Workspace root is not a directory: {0}")]
    WorkspaceRootNotDirectory(PathBuf),
    #[error("failed to inspect Workspace root {path}: {source}")]
    WorkspaceRootMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("Workspace root canonical path changed from {expected} to {observed}")]
    WorkspaceRootCanonicalPathChanged {
        expected: PathBuf,
        observed: PathBuf,
    },
    #[error("Workspace root fingerprint changed")]
    WorkspaceRootFingerprintChanged {
        expected: WorkspaceRootFingerprint,
        observed: WorkspaceRootFingerprint,
    },
    #[error("Workspace command root {command_root} does not match state layout root {layout_root}")]
    LayoutRootMismatch {
        layout_root: PathBuf,
        command_root: PathBuf,
    },
    #[error("failed to observe Workspace layout root fingerprint")]
    LayoutFingerprintObservation {
        #[source]
        source: StateLayoutError,
    },
    #[error("Workspace root fingerprint does not match layout observation")]
    LayoutFingerprintMismatch {
        expected: WorkspaceRootFingerprint,
        observed: WorkspaceRootFingerprint,
    },
    #[error("SQLite runtime policy {setting} is {actual}; expected {expected}")]
    UnhealthyConfiguration {
        setting: &'static str,
        actual: String,
        expected: &'static str,
    },
    #[error("Workspace identity row is missing")]
    WorkspaceIdentityMissing,
    #[error("Workspace Location binding conflict: stored {stored}, requested {requested}")]
    LocationBindingConflict {
        stored: LocationId,
        requested: LocationId,
    },
    #[error("Workspace root fingerprint conflict: expected {expected:?}, observed {observed:?}")]
    WorkspaceRootBindingConflict {
        expected: WorkspaceRootFingerprint,
        observed: WorkspaceRootFingerprint,
    },
    #[error("Workspace journal binding paths do not match the observed state layout")]
    WorkspaceJournalBindingPathMismatch,
    #[error(
        "Workspace journal binding Workspace identity mismatch: expected {expected}, actual {actual}"
    )]
    WorkspaceJournalBindingWorkspaceMismatch {
        expected: WorkspaceId,
        actual: WorkspaceId,
    },
    #[error("existing Workspace binding does not match the observed state layout")]
    ExistingWorkspaceBindingMismatch {
        stored_root: PathBuf,
        observed_root: PathBuf,
        stored_fingerprint: WorkspaceRootFingerprint,
        observed_fingerprint: WorkspaceRootFingerprint,
    },
    #[error("Workspace revision conflict: expected {expected}, actual {actual}")]
    WorkspaceRevisionConflict {
        expected: WorkspaceRevision,
        actual: WorkspaceRevision,
    },
    #[error("Workspace revision overflow at {current}")]
    WorkspaceRevisionOverflow { current: WorkspaceRevision },
    #[error("Activity identity already exists: {0}")]
    ActivityIdConflict(ActivityId),
    #[error("Activity {0} was not found")]
    ActivityNotFound(ActivityId),
    #[error("Activity {0} is terminal and cannot be revived")]
    ActivityTerminal(ActivityId),
    #[error("Activity {0} has no live lease and cannot be attached; mint a new ActivityId")]
    ActivityLeaseUnavailable(ActivityId),
    #[error(
        "Activity {id} lease expired at {lease_until:?}; reconcile it before minting a new ActivityId (observed {observed_at:?})"
    )]
    ExpiredRecoveryRequired {
        id: ActivityId,
        lease_until: TimestampMillis,
        observed_at: TimestampMillis,
    },
    #[error("Activity {0} has an owned lease; use the explicit owner command")]
    ActivityLeaseRequired(ActivityId),
    #[error("invalid Activity transition for {id}: {from:?} -> {to:?}")]
    InvalidActivityTransition {
        id: ActivityId,
        from: ActivityState,
        to: ActivityState,
    },
    #[error(
        "Activity {id} is already live under runtime instance {owner_id} until {lease_until:?}"
    )]
    AlreadyLive {
        id: ActivityId,
        owner_id: RuntimeInstanceId,
        lease_until: TimestampMillis,
    },
    #[error("Activity {id} lease owner mismatch: expected {expected}, actual {actual:?}")]
    LeaseOwnerMismatch {
        id: ActivityId,
        expected: RuntimeInstanceId,
        actual: Option<RuntimeInstanceId>,
    },
    #[error("Activity {id} lease expired at {lease_until:?} before observation {observed_at:?}")]
    LeaseExpired {
        id: ActivityId,
        lease_until: TimestampMillis,
        observed_at: TimestampMillis,
    },
    #[error(
        "Activity lease window is invalid: expiry {lease_until:?} must be after observation {observed_at:?}"
    )]
    InvalidLeaseWindow {
        observed_at: TimestampMillis,
        lease_until: TimestampMillis,
    },
    #[error("Activity lease revision conflict for {id}: expected {expected}, actual {actual}")]
    LeaseRevisionConflict {
        id: ActivityId,
        expected: ActivityLeaseRevision,
        actual: ActivityLeaseRevision,
    },
    #[error("Activity lease revision overflow for {id} at {current}")]
    ActivityLeaseRevisionOverflow {
        id: ActivityId,
        current: ActivityLeaseRevision,
    },
    #[error(transparent)]
    ActivityLeaseBatchLimit(#[from] forge_domain::ActivityLeaseBatchLimitError),
    #[error("Activity lease batch owner mismatch: expected {expected}, actual {actual}")]
    ActivityLeaseBatchOwnerMismatch {
        expected: RuntimeInstanceId,
        actual: RuntimeInstanceId,
    },
    #[error("Activity {0} appears more than once in one lease batch")]
    ActivityLeaseBatchDuplicate(ActivityId),
    #[error("Activity lease batch produced no result for one input command")]
    ActivityBatchInvariant,
    #[error("Activity {id} is not terminal and cannot receive a successor: {state:?}")]
    ActivitySuccessorPredecessorNotTerminal {
        id: ActivityId,
        state: ActivityState,
    },
    #[error(
        "Activity successor conflict for predecessor {predecessor}: existing {existing_successor}, requested {requested_successor}"
    )]
    ActivitySuccessorConflict {
        predecessor: ActivityId,
        existing_successor: ActivityId,
        requested_successor: ActivityId,
    },
    #[error("Activity successor target already exists: {0}")]
    ActivitySuccessorTargetAlreadyExists(ActivityId),
    #[error("Activity successor relation is missing for predecessor {0}")]
    ActivitySuccessorMissing(ActivityId),
    #[error(
        "Activity successor timestamp for predecessor {predecessor} is before terminal update {predecessor_updated_at:?}: observed {observed_at:?}"
    )]
    ActivitySuccessorTimestampOrder {
        predecessor: ActivityId,
        predecessor_updated_at: TimestampMillis,
        observed_at: TimestampMillis,
    },
    #[error("Activity successor relation or successor projection is corrupt for predecessor {0}")]
    ActivitySuccessorCorrupt(ActivityId),
    #[error("Activity belongs to Workspace {actual}, expected {expected}")]
    ActivityWorkspaceMismatch {
        expected: WorkspaceId,
        actual: WorkspaceId,
    },
    #[error("Activity revision conflict for {id}: expected {expected}, actual {actual}")]
    ActivityRevisionConflict {
        id: ActivityId,
        expected: ActivityRevision,
        actual: ActivityRevision,
    },
    #[error("Activity revision overflow for {id} at {current}")]
    ActivityRevisionOverflow {
        id: ActivityId,
        current: ActivityRevision,
    },
    #[error("corrupt Workspace field {field}: {detail}")]
    CorruptRecord { field: &'static str, detail: String },
}
