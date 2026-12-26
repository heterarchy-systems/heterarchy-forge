mod admission_identity;
mod binding_rejection;
mod evaluation_evidence_migration;
mod home_source_migration;
mod home_source_owner;
mod native_closure;
mod recovery_maintenance;
mod recovery_runs;
mod v78_cleanup_migration;

use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Barrier, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forge_domain::{
    ActivityId, ActivityLeaseRevision, ActivityListLimit, ActivityRevision, ActivityState,
    AgentDeclaredRole, AgentDisplayName, AgentInstanceId, AgentInstanceRevision, AgentSessionId,
    AgentTransportKind, AuthenticatedPrincipal, BootstrapActivity, ClaimRecoveryLease,
    CloseActivity, CreateActivity, DagAcceptanceCriterion, DagNodeDefinition, DagNodeId,
    DagNodeObjective, DagNodeOrdinal, DagNodeTitle, DagRevision, DagRevisionId, DagRevisionNumber,
    EstablishWorkspace, GoalContract, GoalId, GoalNodeAttribution, GoalObjective, GoalStatement,
    GoalWorkAttribution, LocationId, ReconcileExpiredActivities, RecoveryLeaseDurationMillis,
    RecoveryLeaseTransitionError, RegisteredActivity, RegisteredDagNode, RegisteredGoal,
    ReleaseActivityLease, RenewActivityLease, RuntimeInstanceId, SourceWriteAuthority,
    TimestampMillis, WorkspaceId, WorkspaceRelativePath, WorkspaceRevision, WorkspaceRoot,
    WriterLeaseId, WriterLeaseRevision,
};
use rusqlite::{Connection, ErrorCode, TransactionBehavior, params};
use uuid::Uuid;

/// Materialize the historical admission key when a migration fixture
/// deliberately downgrades an otherwise current database.
pub(super) fn downgrade_admission_identity(
    connection: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {
    crate::evaluation_schema_fixture::remove_empty_evaluation_schema(connection)?;
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='execution_admission_consumptions')", [], |row| row.get(0)
    )?;
    if !exists {
        return Ok(());
    }
    let execution_is_primary: bool = connection.query_row(
        "SELECT pk > 0 FROM pragma_table_info('execution_admission_consumptions') WHERE name='execution_id'", [], |row| row.get(0)
    )?;
    if !execution_is_primary {
        return Ok(());
    }
    connection.execute_batch("DROP INDEX execution_admission_consumptions_execution_idx; ALTER TABLE execution_admission_consumptions RENAME TO admission_identity_fixture_v68")?;
    crate::workspace_admission_envelopes::create_legacy_schema(connection)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    connection.execute_batch("INSERT INTO execution_admission_consumptions(issuer, request_digest, execution_id, consumed_at_ms) SELECT issuer, request_digest, execution_id, consumed_at_ms FROM admission_identity_fixture_v68; DROP TABLE admission_identity_fixture_v68;")?;
    Ok(())
}

/// Materialize authentic pre-v79 root binding (`workspace.root_fingerprint`
/// set to the observed legacy v1 `[st_dev_le || st_ino_le]` and
/// `workspace_root_binding` dropped) when a migration fixture downgrades a
/// current v79+ database.
pub(super) fn downgrade_root_binding_to_legacy(
    connection: &Connection,
    layout: &WorkspaceStateLayout,
) -> Result<(), Box<dyn std::error::Error>> {
    let legacy_fingerprint = layout.root_binding()?.legacy_fingerprint().into_bytes();
    connection.execute_batch("DROP TABLE IF EXISTS workspace_root_binding;")?;
    let updated = connection.execute(
        "UPDATE workspace SET root_fingerprint = ?1 WHERE singleton = 1",
        params![legacy_fingerprint.as_slice()],
    )?;
    if updated != 1 {
        return Err("expected singleton workspace row while downgrading root binding".into());
    }
    Ok(())
}

use super::{
    BUSY_TIMEOUT, CURRENT_SCHEMA_VERSION, EXPECTED_ACTIVITIES_TABLE_SQL, MAX_DOCTOR_SNAPSHOT_BYTES,
    MIN_SUPPORTED_LEGACY_SCHEMA_VERSION, WORKSPACE_APPLICATION_ID, WorkspaceDoctorIntegrity,
    WorkspaceDoctorOutcome, WorkspaceSchemaShape, WorkspaceStateRemovalBlocker, WorkspaceStore,
    WorkspaceStoreError, validate_doctor_snapshot_size, validate_schema_shape_for_version,
};
use crate::workspace_goals;
use crate::{RecoveryLeaseClaimStatus, RecoveryStoreError};
use forge_workspace::{FORGE_GIT_PROGRAM, WorkspaceStateExclusiveGate, WorkspaceStateLayout};

fn unique_root(label: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let path = std::env::temp_dir().join(format!("forge-workspace-store-{label}-{unique}"));
    fs::create_dir_all(&path)?;
    Ok(path)
}

fn workspace_id(value: u128) -> WorkspaceId {
    WorkspaceId::from_uuid(Uuid::from_u128(value))
}

fn location_id(value: u128) -> LocationId {
    LocationId::from_uuid(Uuid::from_u128(value))
}

fn activity_id(value: u128) -> ActivityId {
    ActivityId::from_uuid(Uuid::from_u128(value))
}

fn runtime_id(value: u128) -> RuntimeInstanceId {
    RuntimeInstanceId::from_uuid(Uuid::from_u128(value))
}

type FileSnapshot = Option<(Vec<u8>, SystemTime)>;

fn file_snapshot(path: &std::path::Path) -> Result<FileSnapshot, Box<dyn std::error::Error>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(Some((fs::read(path)?, metadata.modified()?)))
}

fn timestamp(value: i64) -> Result<TimestampMillis, Box<dyn std::error::Error>> {
    Ok(TimestampMillis::new(value)?)
}

fn insert_stale_doctor_records(
    store: &mut WorkspaceStore,
    workspace: &EstablishWorkspace,
    activity: &RegisteredActivity,
) -> Result<Uuid, Box<dyn std::error::Error>> {
    let execution_id = Uuid::from_u128(0xD013);
    let workspace_id = workspace.id().into_uuid();
    let activity_id = activity.id().into_uuid();
    store.connection.execute(
        "INSERT INTO executions (
            execution_id, workspace_id, activity_id, state, mode, request_digest,
            cwd, timeout_ms, output_limit, workspace_read, workspace_write, network,
            created_at_ms, updated_at_ms, revision
         ) VALUES (?1, ?2, ?3, 0, 0, ?4, NULL, 1000, 16, 1, 0, 0, 20, 20, 1)",
        params![
            execution_id.as_bytes(),
            workspace_id.as_bytes(),
            activity_id.as_bytes(),
            [7_u8; 32].as_slice(),
        ],
    )?;
    Ok(execution_id)
}

fn insert_file_test_goal(
    store: &mut WorkspaceStore,
    workspace_id: WorkspaceId,
    goal_activity_id: forge_domain::ActivityId,
) -> Result<GoalWorkAttribution, Box<dyn std::error::Error>> {
    insert_file_test_goal_seeded(store, workspace_id, goal_activity_id, 0xB108)
}

fn insert_file_test_goal_seeded(
    store: &mut WorkspaceStore,
    workspace_id: WorkspaceId,
    goal_activity_id: forge_domain::ActivityId,
    seed: u128,
) -> Result<GoalWorkAttribution, Box<dyn std::error::Error>> {
    let goal = RegisteredGoal::create(
        GoalId::from_uuid(Uuid::from_u128(seed)),
        workspace_id,
        goal_activity_id,
        GoalContract::new(
            GoalObjective::new("Apply one attributed file mutation".to_owned())?,
            vec![GoalStatement::new("The ChangeSet is durable".to_owned())?],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?,
        timestamp(19)?,
    );
    let _ = workspace_goals::insert_goal(&mut store.connection, &goal)?;
    let definition = DagNodeDefinition::new(
        DagNodeId::from_uuid(Uuid::from_u128(seed + 1)),
        DagNodeOrdinal::new(0)?,
        DagNodeTitle::new("Apply mutation".to_owned())?,
        DagNodeObjective::new("Apply the attributed file mutation".to_owned())?,
        vec![DagAcceptanceCriterion::new(
            "ChangeSet is durable".to_owned(),
        )?],
    )?;
    let dag = DagRevision::new(
        DagRevisionId::from_uuid(Uuid::from_u128(seed + 2)),
        goal.id(),
        goal.revision(),
        DagRevisionNumber::INITIAL,
        None,
        vec![definition.clone()],
        Vec::new(),
        timestamp(19)?,
    )?;
    let nodes = vec![RegisteredDagNode::create(
        goal.id(),
        dag.number(),
        definition,
        timestamp(19)?,
    )];
    let _ = store.insert_dag_revision(&dag, &nodes, &[], None)?;
    let active = store.start_dag_node(crate::DagNodeTransition::new(
        crate::DagTransitionScope::new(
            goal.workspace_id(),
            goal.activity_id(),
            goal.id(),
            goal.revision(),
            dag.number(),
        ),
        nodes[0].id(),
        nodes[0].revision(),
        timestamp(19)?,
    ))?;
    Ok(GoalNodeAttribution::new(
        goal.id(),
        goal.revision(),
        dag.number(),
        active.id(),
        active.revision(),
    )
    .into())
}

fn seed_test_source_write_authority(
    store: &mut WorkspaceStore,
    workspace_id: WorkspaceId,
    activity: &RegisteredActivity,
    attribution: GoalWorkAttribution,
    path: &WorkspaceRelativePath,
    seed: u128,
) -> Result<SourceWriteAuthority, Box<dyn std::error::Error>> {
    let node = attribution.node().ok_or("node attribution missing")?;
    let agent_id = AgentInstanceId::from_uuid(Uuid::from_u128(seed));
    let session_id = AgentSessionId::from_uuid(Uuid::from_u128(seed + 2));
    let lease_id = WriterLeaseId::from_uuid(Uuid::from_u128(seed + 1));
    store.connection.execute(
        "INSERT INTO agent_instances (
            agent_id, workspace_id, activity_id, display_name, declared_role,
            transport_kind, principal_kind, principal_id, attachment_state,
            focus_goal_id, focus_goal_revision, focus_dag_revision,
            focus_node_id, focus_node_revision, created_at_ms, updated_at_ms, revision, session_id
         ) VALUES (?1, ?2, ?3, 'Writer fixture', 'worker', 0, 0, NULL, 0,
                   ?4, ?5, ?6, ?7, ?8, 10, 11, 2, ?9)",
        params![
            agent_id.into_uuid().as_bytes(),
            workspace_id.into_uuid().as_bytes(),
            activity.id().into_uuid().as_bytes(),
            node.goal_id().into_uuid().as_bytes(),
            node.expected_goal_revision().get(),
            node.dag_revision().get(),
            node.node_id().into_uuid().as_bytes(),
            node.expected_node_revision().get(),
            session_id.into_uuid().as_bytes(),
        ],
    )?;
    store.connection.execute(
        "INSERT INTO writer_leases (
            lease_id, workspace_id, activity_id, agent_id, state,
            acquired_at_ms, updated_at_ms, lease_until_ms, revision
         ) VALUES (?1, ?2, ?3, ?4, 0, 12, 12, 100000, 1)",
        params![
            lease_id.into_uuid().as_bytes(),
            workspace_id.into_uuid().as_bytes(),
            activity.id().into_uuid().as_bytes(),
            agent_id.into_uuid().as_bytes(),
        ],
    )?;
    store.connection.execute(
        "INSERT INTO writer_lease_scope_entries (
            lease_id, ordinal, scope_kind, relative_path
         ) VALUES (?1, 0, 0, ?2)",
        params![
            lease_id.into_uuid().as_bytes(),
            path.as_path().as_os_str().as_bytes(),
        ],
    )?;
    Ok(SourceWriteAuthority::new(
        agent_id,
        AgentInstanceRevision::new(2)?,
        AuthenticatedPrincipal::TrustedStdio,
        node,
        lease_id,
        WriterLeaseRevision::INITIAL,
        session_id,
    ))
}

fn command(
    layout: &WorkspaceStateLayout,
    id: WorkspaceId,
    location: LocationId,
    observed_at: i64,
) -> Result<EstablishWorkspace, Box<dyn std::error::Error>> {
    Ok(EstablishWorkspace::new(
        id,
        location,
        WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
        layout.root_fingerprint()?,
        timestamp(observed_at)?,
    ))
}

fn store_with_activity(
    label: &str,
) -> Result<(PathBuf, WorkspaceStateLayout, WorkspaceStore, ActivityId), Box<dyn std::error::Error>>
{
    let root = unique_root(label)?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(100), location_id(101), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let activity = store.create_activity(&CreateActivity::new(
        activity_id(102),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(2)?,
    ))?;
    Ok((root, layout, store, activity.id()))
}

fn install_recovery_commit_failure_guard(
    store: &WorkspaceStore,
) -> Result<(), Box<dyn std::error::Error>> {
    store.connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TEMP TABLE recovery_commit_guard_parent (
             id INTEGER PRIMARY KEY
         );
         CREATE TEMP TABLE recovery_commit_guard_child (
             parent_id INTEGER REFERENCES recovery_commit_guard_parent(id)
                 DEFERRABLE INITIALLY DEFERRED
         );
         CREATE TEMP TRIGGER recovery_commit_guard
         AFTER UPDATE ON recovery_maintenance
         BEGIN
             INSERT INTO recovery_commit_guard_child(parent_id) VALUES (99);
         END;",
    )?;
    Ok(())
}

fn assert_recovery_commit_unknown<T>(outcome: Result<T, WorkspaceStoreError>) {
    assert!(matches!(
        outcome,
        Err(WorkspaceStoreError::RecoveryMaintenanceLeaseCommittedUnconfirmed { source })
            if matches!(source.as_ref(), WorkspaceStoreError::Sqlite(_))
    ));
}

fn journal_execution_fixture(
    label: &str,
) -> Result<
    (
        PathBuf,
        WorkspaceStateLayout,
        WorkspaceStore,
        forge_domain::ExecutionOutputEvent,
    ),
    Box<dyn std::error::Error>,
> {
    let (root, layout, mut store, activity_id) = store_with_activity(label)?;
    let workspace = store.workspace()?;
    let execution_id = forge_domain::ExecutionId::from_uuid(Uuid::now_v7());
    let request = forge_domain::ExecutionRequest::new(
        forge_domain::ExecutionAttribution::new(execution_id, workspace.id(), activity_id),
        forge_domain::ExecutionKind::Structured {
            program: forge_domain::ExecutionProgram::new(PathBuf::from("/usr/bin/printf"))?,
            arguments: Vec::new(),
        },
        None,
        forge_domain::ExecutionLimits::new(
            forge_domain::ExecutionTimeoutMillis::new(1_000)?,
            forge_domain::ExecutionOutputLimit::new(16)?,
        ),
        forge_domain::ExecutionPermissions::new(true, false, false),
    )?;
    let begun = store.begin_execution(&forge_domain::BeginExecution::from_request(
        &request,
        forge_domain::ExecutionRequestDigest::from_bytes([0xE9; 32]),
        timestamp(3)?,
    ))?;
    let running = store.mark_execution_running(forge_domain::MarkExecutionRunning::new(
        begun.record().id(),
        begun.record().revision(),
        timestamp(4)?,
    ))?;
    let event = forge_domain::ExecutionOutputEvent::Chunk(forge_domain::ExecutionOutputChunk::new(
        running.id(),
        forge_domain::ExecutionOutputSequence::new(1)?,
        forge_domain::ExecutionOutputStream::Stdout,
        b"journal-output",
    )?);
    Ok((root, layout, store, event))
}

#[test]
fn execution_journal_output_commit_failure_preserves_unknown_outcome()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, _layout, mut store, event) = journal_execution_fixture("journal-output-commit")?;
    store.connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TEMP TABLE execution_store_commit_guard_parent (
             id INTEGER PRIMARY KEY
         );
         CREATE TEMP TABLE execution_store_commit_guard_child (
             parent_id INTEGER REFERENCES execution_store_commit_guard_parent(id)
                 DEFERRABLE INITIALLY DEFERRED
         );
         CREATE TEMP TRIGGER execution_store_commit_guard
         AFTER INSERT ON execution_output_events
         BEGIN
             INSERT INTO execution_store_commit_guard_child(parent_id) VALUES (99);
         END;",
    )?;
    let outcome = store.append_execution_output_events(std::slice::from_ref(&event));
    assert!(matches!(
        outcome,
        Err(WorkspaceStoreError::ExecutionJournalCommittedUnconfirmed { source })
            if matches!(
                source.as_ref(),
                WorkspaceStoreError::Execution(
                    crate::workspace_executions::ExecutionStoreError::CommittedUnconfirmed {
                        source: inner
                    }
                ) if matches!(inner.as_ref(), crate::workspace_executions::ExecutionStoreError::Sqlite(_))
            )
    ));
    assert_eq!(
        store
            .connection
            .query_row("SELECT COUNT(*) FROM execution_output_events", [], |row| {
                row.get::<_, i64>(0)
            })?,
        0
    );
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn execution_journal_post_commit_binding_failure_requires_readback()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, event) = journal_execution_fixture("journal-output-binding")?;
    let marker = root.join("journal-marker");
    fs::write(&marker, b"preserved")?;
    let original_identity = store.database_identity;
    let outcome =
        store.append_execution_output_events_with_hook(std::slice::from_ref(&event), |store| {
            store.database_identity.inode ^= 1;
        });
    assert!(matches!(
        outcome,
        Err(WorkspaceStoreError::ExecutionJournalCommittedUnconfirmed { .. })
    ));
    store.database_identity = original_identity;
    drop(store);
    let existing =
        WorkspaceStateLayout::inspect_existing(layout.workspace_root())?.ok_or("layout missing")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    let count: i64 = reopened.connection.query_row(
        "SELECT COUNT(*) FROM execution_output_events",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 1);
    assert_eq!(fs::read(&marker)?, b"preserved");
    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn approval_cleanup_postcommit_binding_failure_retains_exact_after_images()
-> Result<(), Box<dyn std::error::Error>> {
    approval_cleanup_postcommit_readback_fixture(crate::ApprovalCleanupMode::AuthorityCancellation)
}

#[test]
fn approval_expiry_postcommit_binding_failure_retains_exact_after_images()
-> Result<(), Box<dyn std::error::Error>> {
    approval_cleanup_postcommit_readback_fixture(crate::ApprovalCleanupMode::ExpiredOnly)
}

fn approval_cleanup_postcommit_readback_fixture(
    mode: crate::ApprovalCleanupMode,
) -> Result<(), Box<dyn std::error::Error>> {
    use forge_domain::{
        ApprovalRequestId, ExecutionAuthorizationRequest, ExecutionId, ExecutionListLimit,
        RegisteredApprovalRequest,
    };

    let (root, layout, mut store, activity) = store_with_activity("cleanup-postcommit")?;
    let workspace = store.workspace()?.id();
    let policy = store.ensure_workspace_policy(timestamp(3)?)?;
    let pending = RegisteredApprovalRequest::pending(
        ApprovalRequestId::from_uuid(Uuid::from_u128(0xCC01)),
        ExecutionAuthorizationRequest::new(
            ExecutionId::from_uuid(Uuid::from_u128(0xCC02)),
            workspace,
            activity,
            forge_domain::ExecutionRequestDigest::from_bytes([0xCC; 32]),
            forge_domain::ExecutionActionClass::DirectStructured,
            forge_domain::RequestedExecutionPermissions::new(
                forge_domain::ExecutionPermissions::new(false, false, false),
            ),
        ),
        policy.revision(),
        timestamp(3)?,
        timestamp(100)?,
    )?;
    let _pending = store.insert_pending_approval(&pending)?;
    let checked = WorkspaceStateLayout::inspect_existing(layout.workspace_root())?
        .ok_or("cleanup fixture layout missing")?;
    let binding = store.journal_binding()?;
    let (plan, expected_state, observed_at) = match mode {
        crate::ApprovalCleanupMode::AuthorityCancellation => (
            store.prepare_approval_cleanup(
                crate::ApprovalCleanupSelector::Workspace,
                timestamp(5)?,
                ExecutionListLimit::new(256)?,
            )?,
            forge_domain::ApprovalRequestState::Cancelled,
            timestamp(5)?,
        ),
        crate::ApprovalCleanupMode::ExpiredOnly => (
            store.prepare_expired_approval_cleanup(
                crate::ApprovalCleanupSelector::Workspace,
                timestamp(150)?,
                ExecutionListLimit::new(256)?,
            )?,
            forge_domain::ApprovalRequestState::Expired,
            timestamp(150)?,
        ),
    };
    let state_root = layout.state_root();
    let moved_state_root = root.join("cleanup-postcommit-state-moved");
    let mut relocation = None;
    let attempt = crate::ApprovalCleanupAttemptId::from_uuid(Uuid::from_u128(0xCC03));
    let outcome =
        store.apply_approval_cleanup_with_posttransaction_hook(&plan, attempt, |_store| {
            relocation = Some(fs::rename(state_root, &moved_state_root));
        });
    relocation.ok_or("postcommit relocation hook did not run")??;
    // Restore the owned fixture before asserting or dropping the open DB.
    fs::rename(&moved_state_root, state_root)?;
    assert!(matches!(
        outcome,
        Err(WorkspaceStoreError::ApprovalCleanupCommittedUnconfirmed { .. })
    ));
    drop(store);
    let reopened = WorkspaceStore::open_existing_journal(&checked, &binding)?;
    assert_eq!(
        reopened.observe_approval_cleanup(&plan)?,
        crate::ApprovalCleanupReadback::SettledTargetState
    );
    let durable = reopened
        .get_approval_request(pending.id())?
        .ok_or("cleanup target missing")?;
    assert_eq!(durable.state(), expected_state);
    assert_eq!(durable.revision(), pending.revision().checked_next()?);
    assert_eq!(durable.decided_at(), Some(observed_at));
    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn cleanup_rejection_binding_change_does_not_return_confirmed_proof()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, activity) = store_with_activity("rejection-binding")?;
    let workspace = store.workspace()?.id();
    let policy = store.ensure_workspace_policy(timestamp(3)?)?;
    let pending = forge_domain::RegisteredApprovalRequest::pending(
        forge_domain::ApprovalRequestId::from_uuid(Uuid::from_u128(0xCD01)),
        forge_domain::ExecutionAuthorizationRequest::new(
            forge_domain::ExecutionId::from_uuid(Uuid::from_u128(0xCD02)),
            workspace,
            activity,
            forge_domain::ExecutionRequestDigest::from_bytes([0xCD; 32]),
            forge_domain::ExecutionActionClass::DirectStructured,
            forge_domain::RequestedExecutionPermissions::new(
                forge_domain::ExecutionPermissions::new(false, false, false),
            ),
        ),
        policy.revision(),
        timestamp(3)?,
        timestamp(100)?,
    )?;
    let _inserted = store.insert_pending_approval(&pending)?;
    let plan = store.prepare_approval_cleanup(
        crate::ApprovalCleanupSelector::Workspace,
        timestamp(5)?,
        forge_domain::ExecutionListLimit::new(256)?,
    )?;
    let other = store.decide_pending_approval(
        pending.id(),
        forge_domain::ApprovalDecision::Reject,
        pending.revision(),
        timestamp(6)?,
    )?;
    let state_root = layout.state_root();
    let moved = root.join("rejection-state-moved");
    let mut relocation = None;
    let outcome = store.apply_approval_cleanup_with_posttransaction_hook(
        &plan,
        crate::ApprovalCleanupAttemptId::from_uuid(Uuid::from_u128(0xCD03)),
        |_store| {
            relocation = Some(fs::rename(state_root, &moved));
        },
    );
    relocation.ok_or("rejection hook did not run")??;
    fs::rename(&moved, state_root)?;
    assert!(
        outcome.is_err(),
        "binding loss returned a confirmed no-write proof"
    );
    assert_eq!(store.get_approval_request(pending.id())?, Some(other));
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

fn copy_directory(source: &std::path::Path, destination: &std::path::Path) -> std::io::Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&source_path)?;
        if metadata.is_dir() {
            copy_directory(&source_path, &destination_path)?;
        } else if metadata.is_file() {
            fs::copy(&source_path, &destination_path)?;
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected non-file Workspace state entry",
            ));
        }
    }
    Ok(())
}

#[test]
fn journal_binding_reopens_exact_store_and_rejects_replacements_and_revision_drift()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, store, _) = store_with_activity("journal-binding")?;
    let binding = store.journal_binding()?;
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let reopened = WorkspaceStore::open_existing_journal(&existing, &binding)?;
    assert_eq!(reopened.workspace()?.id(), binding.workspace_id);
    assert_eq!(reopened.workspace()?.revision(), binding.workspace_revision);
    drop(reopened);

    let moved_root = root.with_file_name(format!(
        "{}-moved",
        root.file_name()
            .ok_or("root name missing")?
            .to_string_lossy()
    ));
    fs::rename(&root, &moved_root)?;
    fs::create_dir(&root)?;
    assert!(matches!(
        WorkspaceStore::open_existing_journal(&existing, &binding),
        Err(WorkspaceStoreError::WorkspaceRootBindingConflict { .. })
    ));
    fs::remove_dir_all(&root)?;
    fs::rename(&moved_root, &root)?;

    let state_root = root.join(".heterarchy-forge");
    let moved_state = root.join(".heterarchy-forge-moved");
    fs::rename(&state_root, &moved_state)?;
    fs::create_dir(&state_root)?;
    assert!(matches!(
        WorkspaceStore::open_existing_journal(&existing, &binding),
        Err(WorkspaceStoreError::StateRootChanged(_))
    ));
    fs::remove_dir_all(&state_root)?;
    fs::rename(&moved_state, &state_root)?;

    let database = existing.database_path();
    let moved_database = root.join("state-replacement.sqlite3");
    fs::rename(&database, &moved_database)?;
    fs::copy(&moved_database, &database)?;
    assert!(matches!(
        WorkspaceStore::open_existing_journal(&existing, &binding),
        Err(WorkspaceStoreError::DatabasePathChanged(_))
    ));
    fs::remove_file(&database)?;
    fs::rename(&moved_database, &database)?;

    let connection = Connection::open(&database)?;
    connection.execute(
        "UPDATE workspace SET revision = ?1, updated_at_ms = ?2 WHERE singleton = 1",
        params![2_i64, 2_i64],
    )?;
    assert!(matches!(
        WorkspaceStore::open_existing_journal(&existing, &binding),
        Err(WorkspaceStoreError::WorkspaceRevisionConflict { .. })
    ));
    connection.execute(
        "UPDATE workspace SET revision = ?1, updated_at_ms = ?2 WHERE singleton = 1",
        params![binding.workspace_revision.get(), 1_i64],
    )?;
    drop(connection);

    // Keep the original layout exercised explicitly; it must remain the
    // only accepted path after all replacement attempts have been undone.
    let restored = WorkspaceStore::open_existing_journal(&existing, &binding)?;
    assert_eq!(restored.workspace()?.location_id(), binding.location_id);
    drop(restored);
    drop(layout);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn journal_binding_ignores_lifetime_wal_identity_and_reopens_after_rotation()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, _) = store_with_activity("journal-binding-wal")?;
    let binding = store.journal_binding()?;
    assert_eq!(binding, binding.clone());
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;

    let first = WorkspaceStore::open_existing_journal(&existing, &binding)?;
    assert_eq!(first.workspace()?.id(), binding.workspace_id);
    drop(first);

    store
        .connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
    let workspace = store.workspace()?;
    store.create_activity(&CreateActivity::new(
        activity_id(0xE180),
        workspace.id(),
        workspace.revision(),
        timestamp(4)?,
    ))?;

    let after_rotation = WorkspaceStore::open_existing_journal(&existing, &binding)?;
    assert_eq!(after_rotation.workspace()?.id(), binding.workspace_id);
    drop(after_rotation);
    drop(store);
    drop(layout);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn journal_binding_rejects_old_schema_without_migration() -> Result<(), Box<dyn std::error::Error>>
{
    let (root, _layout, store, _) = store_with_activity("journal-old-schema")?;
    let binding = store.journal_binding()?;
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let database = existing.database_path();
    let connection = Connection::open(&database)?;
    connection.pragma_update(None, "user_version", MIN_SUPPORTED_LEGACY_SCHEMA_VERSION)?;
    drop(connection);

    assert!(matches!(
        WorkspaceStore::open_existing_journal(&existing, &binding),
        Err(WorkspaceStoreError::OutdatedSchema {
            actual: MIN_SUPPORTED_LEGACY_SCHEMA_VERSION,
            current: CURRENT_SCHEMA_VERSION,
        })
    ));
    let connection = Connection::open(&database)?;
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!(version, MIN_SUPPORTED_LEGACY_SCHEMA_VERSION);
    drop(connection);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn queue_settings_post_commit_binding_failure_requires_readback()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, _) = store_with_activity("queue-commit-unknown")?;
    let original_identity = store.database_identity;
    let settings = crate::QueueSettings::new(heterarchy_orchestration_policy::QueueCapacity::C64);
    let outcome =
        store.replace_workspace_queue_settings_with_hook(settings, None, timestamp(3)?, |store| {
            store.database_identity.inode ^= 1;
        });
    assert!(matches!(
        outcome,
        Err(WorkspaceStoreError::WorkspaceQueueSettingsCommittedUnconfirmed { .. })
    ));
    store.database_identity = original_identity;
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(layout.workspace_root())?
        .ok_or("missing Workspace after committed preference")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    let observed = reopened
        .get_workspace_queue_settings()?
        .ok_or("committed row missing")?;
    assert_eq!(observed.settings(), settings);
    assert_eq!(observed.revision(), crate::QueueSettingsRevision::INITIAL);
    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn queue_settings_sqlite_commit_failure_preserves_unknown_outcome()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, _layout, mut store, _) = store_with_activity("queue-sqlite-commit-unknown")?;
    store.connection.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TEMP TABLE queue_commit_guard_parent (
             id INTEGER PRIMARY KEY
         );
         CREATE TEMP TABLE queue_commit_guard_child (
             parent_id INTEGER REFERENCES queue_commit_guard_parent(id)
                 DEFERRABLE INITIALLY DEFERRED
         );
         CREATE TEMP TRIGGER queue_commit_guard
         AFTER INSERT ON workspace_queue_settings
         BEGIN
             INSERT INTO queue_commit_guard_child(parent_id) VALUES (99);
         END;",
    )?;

    let outcome = store.replace_workspace_queue_settings(
        crate::QueueSettings::new(heterarchy_orchestration_policy::QueueCapacity::C32),
        None,
        timestamp(3)?,
    );
    assert!(matches!(
        outcome,
        Err(WorkspaceStoreError::WorkspaceQueueSettingsCommittedUnconfirmed { .. })
    ));
    assert_eq!(store.get_workspace_queue_settings()?, None);

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn writer_lease_post_commit_binding_failure_preserves_durable_acquisition()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, activity_id) = store_with_activity("lease-commit-unknown")?;
    let workspace = store.workspace()?;
    let activity = store.get_activity(activity_id)?.ok_or("missing Activity")?;
    let attribution = insert_file_test_goal(&mut store, workspace.id(), activity_id)?;
    let authority = seed_test_source_write_authority(
        &mut store,
        workspace.id(),
        &activity,
        attribution,
        &WorkspaceRelativePath::new("seed.txt".into())?,
        0xC200,
    )?;
    store.capture_sidecar_identities()?;
    let lease_id = WriterLeaseId::from_uuid(Uuid::from_u128(0xC300));
    let command = forge_domain::AcquireWriterLease::new(
        lease_id,
        workspace.id(),
        activity_id,
        authority.agent_id(),
        forge_domain::WriterLeaseScope::new(vec![forge_domain::WriterLeaseScopeEntry::new(
            forge_domain::WriterLeaseScopeKind::ExactPath,
            WorkspaceRelativePath::new("committed.txt".into())?,
        )])?,
        forge_domain::WriterLeaseDurationMillis::new(1000)?,
        timestamp(20)?,
        authority.session_id(),
        AuthenticatedPrincipal::TrustedStdio,
    )?;
    let identity = store.database_identity;
    let result =
        store.acquire_writer_lease_with_hook(&command, |store| store.database_identity.inode ^= 1);
    assert!(matches!(
        result,
        Err(WorkspaceStoreError::WriterLeaseCommittedUnconfirmed { .. })
    ));
    store.database_identity = identity;
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(layout.workspace_root())?
        .ok_or("missing Workspace after lease commit")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    let durable = reopened
        .get_writer_lease(lease_id)?
        .ok_or("committed lease missing")?;
    assert_eq!(durable.id(), lease_id);
    assert_eq!(durable.revision(), WriterLeaseRevision::INITIAL);
    assert_eq!(durable.agent_id(), authority.agent_id());
    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

fn goal_mutation_fixture(
    label: &str,
) -> Result<
    (
        PathBuf,
        WorkspaceStateLayout,
        WorkspaceStore,
        forge_domain::GoalMutationCommand,
    ),
    Box<dyn std::error::Error>,
> {
    let (root, layout, mut store, activity_id) = store_with_live_activity(label)?;
    let workspace = store.workspace()?;
    let activity = store.get_activity(activity_id)?.ok_or("Activity missing")?;
    let attribution = insert_file_test_goal(&mut store, workspace.id(), activity_id)?;
    let authority = seed_test_source_write_authority(
        &mut store,
        workspace.id(),
        &activity,
        attribution,
        &WorkspaceRelativePath::new("goal-receipt.txt".into())?,
        0xCE00,
    )?;
    store.capture_sidecar_identities()?;
    let binding = store.claim_activity_coordinator(
        forge_domain::ClaimActivityCoordinator::new(
            workspace.id(),
            activity_id,
            authority.agent_id(),
            AuthenticatedPrincipal::TrustedStdio,
            timestamp(20)?,
            authority.session_id(),
        ),
        timestamp(99)?,
    )?;
    let actor = forge_domain::ActivityCoordinatorActor::new(
        workspace.id(),
        activity_id,
        authority.agent_id(),
        binding.revision(),
        AuthenticatedPrincipal::TrustedStdio,
        authority.session_id(),
    );
    let command = forge_domain::GoalMutationCommand::new(
        forge_domain::GoalMutationRequestId::from_uuid(Uuid::from_u128(0xCE10)),
        actor,
        workspace.revision(),
        attribution.goal().goal_id(),
        Some(forge_domain::GoalRevision::INITIAL),
        timestamp(21)?,
        forge_domain::GoalMutationAction::Transition(forge_domain::GoalLifecycleAction::Pause),
    )?;
    Ok((root, layout, store, command))
}

fn fixture_goal(
    store: &WorkspaceStore,
    command: &forge_domain::GoalMutationCommand,
    value: u128,
    created_at_ms: i64,
) -> Result<RegisteredGoal, Box<dyn std::error::Error>> {
    let base = store
        .get_goal(command.goal_id())?
        .ok_or("fixture Goal missing")?;
    Ok(RegisteredGoal::create(
        GoalId::from_uuid(Uuid::from_u128(value)),
        command.actor().workspace_id(),
        command.actor().activity_id(),
        base.contract().clone(),
        timestamp(created_at_ms)?,
    ))
}

fn store_with_live_activity(
    label: &str,
) -> Result<(PathBuf, WorkspaceStateLayout, WorkspaceStore, ActivityId), Box<dyn std::error::Error>>
{
    let root = unique_root(label)?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(100), location_id(101), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let activity = activity_id(102);
    store.bootstrap_activity(&forge_domain::BootstrapActivity::new(
        activity,
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        forge_domain::RuntimeInstanceId::from_uuid(Uuid::from_u128(103)),
        timestamp(100)?,
        timestamp(2)?,
    ))?;
    Ok((root, layout, store, activity))
}

#[test]
fn activity_lease_released_through_store_blocks_live_coordinator_authorization()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, _layout, mut store, activity_id) =
        store_with_live_activity("released-activity-admission")?;
    let workspace_id = store.workspace()?.id();
    let agent = inventory_seeded_agent(&store, workspace_id, activity_id, 0xF801)?;
    let session_id = agent
        .session_id()
        .ok_or("released-lease Coordinator session missing")?;
    let binding = store.claim_activity_coordinator(
        forge_domain::ClaimActivityCoordinator::new(
            workspace_id,
            activity_id,
            agent.id(),
            agent.principal(),
            timestamp(4)?,
            session_id,
        ),
        timestamp(99)?,
    )?;
    let actor = forge_domain::ActivityCoordinatorActor::new(
        workspace_id,
        activity_id,
        agent.id(),
        binding.revision(),
        agent.principal(),
        session_id,
    );
    store.release_activity_lease(&ReleaseActivityLease::new(
        activity_id,
        forge_domain::RuntimeInstanceId::from_uuid(Uuid::from_u128(103)),
        ActivityLeaseRevision::INITIAL,
        timestamp(99)?,
    ))?;

    assert!(matches!(
        crate::workspace_coordinators::authorize_live_in_transaction(
            &store.connection,
            actor,
            timestamp(99)?,
        ),
        Err(crate::CoordinatorStoreError::ActivityLeaseNotLive(actual))
            if actual == activity_id
    ));
    assert!(
        crate::workspace_coordinators::authorize_in_transaction(&store.connection, actor).is_ok()
    );
    fs::remove_dir_all(root)?;
    Ok(())
}

fn release_goal_mutation_fixture_lease(
    store: &mut WorkspaceStore,
    command: &forge_domain::GoalMutationCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    store.release_writer_lease(
        command.actor().workspace_id(),
        command.actor().activity_id(),
        forge_domain::ReleaseWriterLease::new(
            WriterLeaseId::from_uuid(Uuid::from_u128(0xCE01)),
            AgentInstanceId::from_uuid(Uuid::from_u128(0xCE00)),
            WriterLeaseRevision::INITIAL,
            timestamp(22)?,
            AgentSessionId::from_uuid(Uuid::from_u128(0xCE02)),
            AuthenticatedPrincipal::TrustedStdio,
        ),
    )?;
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "One lifecycle regression covers rollback, deletion, strict reuse fencing, and reopen."
)]
#[test]
fn goal_creation_watermark_fences_deleted_identity_and_survives_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, command) = goal_mutation_fixture("goal-create-watermark")?;
    let goal_id = GoalId::from_uuid(Uuid::from_u128(0xCE90));
    release_goal_mutation_fixture_lease(&mut store, &command)?;

    let rejected = fixture_goal(&store, &command, 0xCE91, 25)?;
    store.connection.execute_batch(
        "CREATE TRIGGER reject_goal_created BEFORE INSERT ON semantic_events
         WHEN NEW.event_kind = 'goal_created'
         BEGIN SELECT RAISE(ABORT, 'injected GoalCreated failure'); END",
    )?;
    assert!(
        store
            .insert_goal(command.actor(), &rejected, timestamp(99)?)
            .is_err()
    );
    assert!(store.get_goal(rejected.id())?.is_none());
    assert_eq!(
        crate::workspace_goal_creation_watermarks::greatest_created_at_ms(
            &store.connection,
            command.actor().workspace_id(),
            rejected.id(),
        )?,
        None,
        "the watermark must roll back with a failed GoalCreated append"
    );
    store
        .connection
        .execute_batch("DROP TRIGGER reject_goal_created")?;

    let goal = fixture_goal(&store, &command, 0xCE90, 30)?;
    assert_eq!(goal.id(), goal_id);
    assert_eq!(
        store.insert_goal(command.actor(), &goal, timestamp(99)?)?,
        goal
    );
    assert_eq!(
        store.insert_goal(command.actor(), &goal, timestamp(99)?)?,
        goal
    );
    drop(store);

    let existing = WorkspaceStateLayout::inspect_existing(layout.workspace_root())?
        .ok_or("Workspace missing before Goal deletion")?;
    let gate = WorkspaceStateExclusiveGate::acquire(
        existing.workspace_root(),
        existing.root_fingerprint()?,
    )?;
    let mut deletion = WorkspaceStore::open_goal_deletion(&existing, &gate)?;
    let request = forge_domain::GoalDeletionRequest::new(
        forge_domain::GoalDeletionTarget::Goal,
        goal.workspace_id(),
        goal.activity_id(),
        goal.id(),
        goal.timestamps().created_at(),
        goal.revision(),
        None,
    );
    let crate::GoalDeletionAdmission::Staged(stage) =
        deletion.stage_local(request, timestamp(40)?)?
    else {
        return Err("SQL-only Goal deletion unexpectedly resumed cleanup".into());
    };
    assert!(stage.cleanup_id().is_none());
    assert!(stage.artifacts().is_empty());
    drop(deletion);
    drop(gate);

    let existing = WorkspaceStateLayout::inspect_existing(layout.workspace_root())?
        .ok_or("Workspace missing after Goal deletion")?;
    let mut reopened = WorkspaceStore::open_existing(&existing)?;
    assert!(reopened.get_goal(goal.id())?.is_none());
    for created_at_ms in [30, 29] {
        let reused = RegisteredGoal::create(
            goal.id(),
            goal.workspace_id(),
            goal.activity_id(),
            goal.contract().clone(),
            timestamp(created_at_ms)?,
        );
        assert!(matches!(
            reopened.insert_goal(command.actor(), &reused, timestamp(99)?),
            Err(WorkspaceStoreError::Goal(
                crate::GoalStoreError::CreationTimestampNotIncreasing { goal_id: rejected_id }
            )) if rejected_id == goal.id()
        ));
    }
    let later = RegisteredGoal::create(
        goal.id(),
        goal.workspace_id(),
        goal.activity_id(),
        goal.contract().clone(),
        timestamp(41)?,
    );
    assert_eq!(
        reopened.insert_goal(command.actor(), &later, timestamp(99)?)?,
        later
    );
    assert_eq!(
        reopened.insert_goal(command.actor(), &later, timestamp(99)?)?,
        later
    );
    assert!(
        reopened
            .connection
            .execute(
                "DELETE FROM goal_creation_watermarks
             WHERE workspace_id = ?1 AND goal_id = ?2",
                params![
                    goal.workspace_id().into_uuid().as_bytes(),
                    goal.id().into_uuid().as_bytes(),
                ],
            )
            .is_err()
    );
    assert_eq!(
        crate::workspace_goal_creation_watermarks::greatest_created_at_ms(
            &reopened.connection,
            goal.workspace_id(),
            goal.id(),
        )?,
        Some(41)
    );
    drop(reopened);

    let existing = WorkspaceStateLayout::inspect_existing(layout.workspace_root())?
        .ok_or("Workspace missing after Goal recreation")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(reopened.get_goal(goal.id())?, Some(later));
    assert_eq!(
        crate::workspace_goal_creation_watermarks::greatest_created_at_ms(
            &reopened.connection,
            goal.workspace_id(),
            goal.id(),
        )?,
        Some(41)
    );
    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn goal_receipt_failure_rolls_back_goal_and_semantic_event()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, _layout, mut store, command) = goal_mutation_fixture("goal-receipt-rollback")?;
    let before = store.get_goal(command.goal_id())?.ok_or("Goal missing")?;
    let events: i64 =
        store
            .connection
            .query_row("SELECT COUNT(*) FROM semantic_events", [], |row| row.get(0))?;
    store.connection.execute_batch("CREATE TRIGGER reject_goal_receipt BEFORE INSERT ON goal_mutation_receipts BEGIN SELECT RAISE(ABORT, 'injected receipt failure'); END")?;
    assert!(
        store
            .apply_goal_mutation(&command, None, timestamp(99)?)
            .is_err()
    );
    assert_eq!(store.get_goal(command.goal_id())?, Some(before));
    assert!(store.goal_mutation_receipt(command.request_id())?.is_none());
    let after: i64 =
        store
            .connection
            .query_row("SELECT COUNT(*) FROM semantic_events", [], |row| row.get(0))?;
    assert_eq!(events, after);
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn goal_receipt_replay_does_not_project_another_activity_goal()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, _layout, mut store, command) = goal_mutation_fixture("goal-replay-scope")?;
    let first = store.apply_goal_mutation(&command, None, timestamp(99)?)?;
    let other_id = ActivityId::from_uuid(Uuid::from_u128(0xCE20));
    let _other = store.create_activity(&CreateActivity::new(
        other_id,
        command.actor().workspace_id(),
        command.workspace_revision(),
        timestamp(22)?,
    ))?;
    // Exercise the defensive scope boundary even if the current Goal row
    // now belongs elsewhere; the historical receipt remains in its original scope.
    store.connection.execute(
        "UPDATE goals SET activity_id = ?1 WHERE goal_id = ?2",
        params![
            other_id.into_uuid().as_bytes(),
            command.goal_id().into_uuid().as_bytes()
        ],
    )?;
    let replay = store.apply_goal_mutation(&command, None, timestamp(99)?)?;
    assert!(replay.replayed());
    assert_eq!(replay.receipt(), first.receipt());
    assert!(replay.current_goal().is_none());
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn expired_exact_goal_mutation_replay_is_blocked_but_receipt_readback_survives()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, _layout, mut store, fixture_command) =
        goal_mutation_fixture("goal-replay-expired-authority")?;
    let goal_id = GoalId::from_uuid(Uuid::from_u128(0xCE30));
    let command = forge_domain::GoalMutationCommand::new(
        forge_domain::GoalMutationRequestId::from_uuid(Uuid::from_u128(0xCE31)),
        fixture_command.actor(),
        fixture_command.workspace_revision(),
        goal_id,
        None,
        timestamp(0)?,
        forge_domain::GoalMutationAction::Create(Box::new(GoalContract::new(
            GoalObjective::new("Create with an immutable old audit time".to_owned())?,
            vec![GoalStatement::new(
                "The lease gate uses admission time".to_owned(),
            )?],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?)),
    )?;

    let applied = store.apply_goal_mutation(&command, None, timestamp(99)?)?;
    assert_eq!(applied.receipt().data().observed_at, timestamp(0)?);

    let replay = store.replay_goal_mutation(&command, timestamp(100)?);
    assert!(matches!(
        replay,
        Err(WorkspaceStoreError::GoalMutation(
            crate::GoalMutationStoreError::Coordinator(
                crate::CoordinatorStoreError::ActivityLeaseNotLive(activity_id)
            )
        )) if activity_id == fixture_command.actor().activity_id()
    ));

    let readback = store
        .goal_mutation_receipt(command.request_id())?
        .ok_or("historical Goal mutation receipt missing after lease expiry")?;
    assert_eq!(&readback, applied.receipt());
    assert_eq!(store.get_goal(goal_id)?, applied.current_goal().cloned());
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn goal_receipt_survives_postcommit_binding_failure() -> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, command) = goal_mutation_fixture("goal-receipt-postcommit")?;
    let original_identity = store.database_identity;
    let result = store.apply_goal_mutation_with_hook(&command, None, timestamp(99)?, |store| {
        store.database_identity.inode ^= 1;
    });
    assert!(matches!(
        result,
        Err(WorkspaceStoreError::PlanningCommittedUnconfirmed { .. })
    ));
    store.database_identity = original_identity;
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(layout.workspace_root())?
        .ok_or("Workspace missing")?;
    let mut store = WorkspaceStore::open_existing(&existing)?;
    let receipt = store
        .goal_mutation_receipt(command.request_id())?
        .ok_or("receipt missing")?;
    assert_eq!(receipt.data().digest, command.digest());
    assert_eq!(
        receipt.data().result_revision,
        forge_domain::GoalRevision::new(2)?
    );
    assert_eq!(
        receipt.data().result_status,
        forge_domain::GoalStatusKind::Paused
    );
    assert_eq!(
        store
            .get_goal(command.goal_id())?
            .ok_or("Goal missing")?
            .revision(),
        receipt.data().result_revision
    );
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

fn open_with_timeout(
    layout: &WorkspaceStateLayout,
    command: &EstablishWorkspace,
    timeout: Duration,
) -> Result<WorkspaceStore, WorkspaceStoreError> {
    WorkspaceStore::open_or_establish_with_timeout(layout, command, timeout)
}

#[test]
fn finite_scope_schema_upgrade_preserves_scope_and_reopens()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, store, _) = store_with_activity("unlimited-scope-upgrade")?;
    drop(store);
    let connection = Connection::open(layout.database_path())?;
    connection.execute(
        "INSERT INTO auto_approval_scopes
         (scope_id, workspace_id, activity_id, action_class, workspace_read,
          workspace_write, network, policy_revision, expires_at_ms, max_uses,
          used_count, state, created_at_ms, updated_at_ms, revision)
         SELECT x'11111111111141118111111111111111', workspace_id, NULL,
                1, 1, 0, 0, 1, 1000, 10, 7, 0, 0, 0, 1 FROM workspace",
        [],
    )?;
    crate::workspace_approvals::rebuild_v55_auto_scopes_fixture(&connection)?;
    remove_recovery_runs_schema(&connection)?;
    connection.execute_batch("DROP TABLE IF EXISTS execution_native_closures;")?;
    downgrade_root_binding_to_legacy(&connection, &layout)?;
    connection.pragma_update(None, "user_version", 55)?;
    drop(connection);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let migrated = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(migrated.health()?.schema_version(), CURRENT_SCHEMA_VERSION);
    let finite: (Option<i64>, i64) = migrated.connection.query_row(
        "SELECT max_uses, used_count FROM auto_approval_scopes
         WHERE scope_id = x'11111111111141118111111111111111'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(finite, (Some(10), 7));
    migrated.connection.execute(
        "UPDATE auto_approval_scopes SET max_uses = NULL, used_count = 1001
         WHERE scope_id = x'11111111111141118111111111111111'",
        [],
    )?;
    drop(migrated);
    let reopened = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(reopened.health()?.schema_version(), CURRENT_SCHEMA_VERSION);
    let unlimited: (Option<i64>, i64) = reopened.connection.query_row(
        "SELECT max_uses, used_count FROM auto_approval_scopes
         WHERE scope_id = x'11111111111141118111111111111111'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(unlimited, (None, 1001));
    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

fn remove_recovery_runs_schema(connection: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    downgrade_admission_identity(connection)?;
    connection.execute_batch(
        "DROP TRIGGER IF EXISTS agent_binding_activations_block_rejection;
        DROP TRIGGER IF EXISTS agent_binding_rejections_block_activation;
        DROP TABLE IF EXISTS agent_binding_rejections;
        DROP TABLE IF EXISTS recovery_run_executions;
        DROP TABLE IF EXISTS recovery_run_activities;
        DROP TABLE IF EXISTS recovery_runs;",
    )?;
    Ok(())
}

fn seed_assignment_for_offer_seal_migration(
    store: &mut WorkspaceStore,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
) -> Result<forge_domain::RegisteredAgentAssignment, Box<dyn std::error::Error>> {
    let coordinator_agent = migration_test_agent(workspace_id, activity_id, 0xB510)?;
    let target_agent = migration_test_agent(workspace_id, activity_id, 0xB520)?;
    for (agent, event_id) in [
        (&coordinator_agent, Uuid::from_u128(0xB511)),
        (&target_agent, Uuid::from_u128(0xB521)),
    ] {
        crate::legacy_agent_seed::seed_agent(
            &store.connection,
            agent,
            Some(forge_domain::AgentEventId::from_uuid(event_id)),
        )?;
    }
    let coordinator_session = coordinator_agent
        .session_id()
        .ok_or("migration Coordinator session missing")?;
    let binding = store.claim_activity_coordinator(
        forge_domain::ClaimActivityCoordinator::new(
            workspace_id,
            activity_id,
            coordinator_agent.id(),
            AuthenticatedPrincipal::TrustedStdio,
            timestamp(4)?,
            coordinator_session,
        ),
        timestamp(99)?,
    )?;
    let coordinator = forge_domain::ActivityCoordinatorActor::new(
        workspace_id,
        activity_id,
        coordinator_agent.id(),
        binding.revision(),
        AuthenticatedPrincipal::TrustedStdio,
        coordinator_session,
    );
    let goal = RegisteredGoal::create(
        GoalId::from_uuid(Uuid::from_u128(0xB530)),
        workspace_id,
        activity_id,
        GoalContract::new(
            GoalObjective::new("Preserve this Assignment during migration".to_owned())?,
            vec![GoalStatement::new(
                "The prior Assignment remains readable".to_owned(),
            )?],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?,
        timestamp(5)?,
    );
    let goal = store.insert_goal(coordinator, &goal, timestamp(99)?)?;
    let definition = DagNodeDefinition::new(
        DagNodeId::from_uuid(Uuid::from_u128(0xB531)),
        DagNodeOrdinal::new(0)?,
        DagNodeTitle::new("Retained Assignment".to_owned())?,
        DagNodeObjective::new("Remain durably registered".to_owned())?,
        vec![DagAcceptanceCriterion::new(
            "The Assignment row remains".to_owned(),
        )?],
    )?;
    let dag = DagRevision::new(
        DagRevisionId::from_uuid(Uuid::from_u128(0xB532)),
        goal.id(),
        goal.revision(),
        DagRevisionNumber::INITIAL,
        None,
        vec![definition.clone()],
        Vec::new(),
        timestamp(6)?,
    )?;
    let node = RegisteredDagNode::create(goal.id(), dag.number(), definition, timestamp(6)?);
    let _ = store.insert_dag_revision(&dag, std::slice::from_ref(&node), &[], None)?;
    let target = forge_domain::AgentAssignmentTarget::new(
        target_agent.id(),
        target_agent
            .session_id()
            .ok_or("migration target session missing")?,
        target_agent.principal(),
        target_agent.revision(),
    );
    let offer = forge_domain::OfferAgentAssignment::new(
        forge_domain::AgentAssignmentId::from_uuid(Uuid::from_u128(0xB533)),
        coordinator,
        target,
        goal.id(),
        goal.revision(),
        goal.timestamps().created_at(),
        dag.number(),
        forge_domain::DagHeadRevision::INITIAL,
        node.id(),
        node.revision(),
        None,
        timestamp(7)?,
    );
    Ok(store.offer_agent_assignment(&offer, timestamp(99)?)?)
}

fn migration_test_agent(
    workspace: WorkspaceId,
    activity: ActivityId,
    seed: u128,
) -> Result<forge_domain::RegisteredAgentInstance, Box<dyn std::error::Error>> {
    Ok(forge_domain::RegisteredAgentInstance::create_bound(
        AgentInstanceId::from_uuid(Uuid::from_u128(seed)),
        workspace,
        activity,
        AgentSessionId::from_uuid(Uuid::from_u128(seed + 1)),
        AgentDisplayName::new("migration participant".to_owned())?,
        AgentDeclaredRole::new("worker".to_owned())?,
        AgentTransportKind::Stdio,
        AuthenticatedPrincipal::TrustedStdio,
        timestamp(3)?,
    ))
}

#[test]
fn binding_reservation_survives_reopen_but_never_creates_an_agent()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, activity) = store_with_activity("binding-reservation")?;
    let frozen = store.freeze_agent_operations(&crate::AgentOperationsFreezeRequest::new(
        Uuid::from_u128(0xBC101),
        Uuid::from_u128(0xBC102),
        timestamp(4)?,
    )?)?;
    let request = crate::AgentBindingReservationRequest::new(
        Uuid::from_u128(0xBC103),
        activity,
        AgentInstanceId::from_uuid(Uuid::from_u128(0xBC104)),
        AgentSessionId::from_uuid(Uuid::from_u128(0xBC105)),
        AuthenticatedPrincipal::TrustedStdio,
        timestamp(5)?,
    )?;
    let first = store.reserve_agent_binding(&frozen, &request, timestamp(6)?)?;
    assert_eq!(
        store.reserve_agent_binding(&frozen, &request, timestamp(7)?)?,
        first
    );
    assert!(store.get_agent(request.agent_id())?.is_none());
    for table in [
        "agent_instances",
        "agent_presence",
        "agent_events",
        "agent_inbox",
    ] {
        let count: i64 =
            store
                .connection
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })?;
        assert_eq!(
            count, 0,
            "reservation must not create active operation state"
        );
    }
    let conflicting = crate::AgentBindingReservationRequest::new(
        Uuid::from_u128(0xBC106),
        activity,
        AgentInstanceId::from_uuid(Uuid::from_u128(0xBC107)),
        request.session_id(),
        request.principal(),
        request.requested_at(),
    )?;
    assert!(
        store
            .reserve_agent_binding(&frozen, &conflicting, timestamp(7)?)
            .is_err()
    );
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let mut store = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(
        store.agent_binding_reservation(request.request_id())?,
        Some(first)
    );
    let _released = store.release_agent_operations_freeze(
        frozen.migration_id(),
        frozen.revision(),
        timestamp(8)?,
    )?;
    assert!(
        store
            .reserve_agent_binding(&frozen, &request, timestamp(9)?)
            .is_err()
    );
    assert!(store.get_agent(request.agent_id())?.is_none());
    assert!(
        store
            .agent_binding_reservation(request.request_id())?
            .is_some()
    );
    drop(store);
    drop(layout);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn operations_freeze_fences_stale_connections_and_survives_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, activity) = store_with_activity("operations-freeze")?;
    let (other_root, _, other, other_activity) = store_with_activity("operations-other")?;
    let agent = migration_test_agent(store.workspace()?.id(), activity, 0xFA001)?;
    crate::legacy_agent_seed::seed_agent(
        &store.connection,
        &agent,
        Some(forge_domain::AgentEventId::from_uuid(Uuid::from_u128(
            0xFA003,
        ))),
    )?;
    let mut stale = Connection::open(layout.database_path())?;
    let request = crate::AgentOperationsFreezeRequest::new(
        Uuid::from_u128(0xFA004),
        Uuid::from_u128(0xFA005),
        timestamp(4)?,
    )?;
    let frozen = store.freeze_agent_operations(&request)?;
    assert_eq!(store.freeze_agent_operations(&request)?, frozen);
    let transaction = stale.transaction()?;
    transaction.execute("UPDATE activities SET updated_at_ms = 100", [])?;
    assert!(
        transaction
            .execute(
                "UPDATE agent_instances SET display_name = 'stale writer'",
                []
            )
            .is_err()
    );
    drop(transaction);
    assert_eq!(
        store
            .get_activity(activity)?
            .ok_or("activity missing")?
            .updated_at(),
        timestamp(2)?
    );
    let other_agent = migration_test_agent(other.workspace()?.id(), other_activity, 0xFA006)?;
    crate::legacy_agent_seed::seed_agent(
        &other.connection,
        &other_agent,
        Some(forge_domain::AgentEventId::from_uuid(Uuid::from_u128(
            0xFA008,
        ))),
    )?;
    drop(stale);
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let mut reopened = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(
        reopened.agent_operations_freeze(Uuid::from_u128(0xFA004))?,
        Some(frozen)
    );
    let released =
        reopened.release_agent_operations_freeze(Uuid::from_u128(0xFA004), 1, timestamp(6)?)?;
    assert_eq!(
        reopened.release_agent_operations_freeze(Uuid::from_u128(0xFA004), 1, timestamp(6)?)?,
        released
    );
    assert_eq!(reopened.freeze_agent_operations(&request)?, released);
    drop(reopened);
    drop(other);
    fs::remove_dir_all(root)?;
    fs::remove_dir_all(other_root)?;
    Ok(())
}

#[test]
fn fresh_reopen_preserves_identity_activities_and_health() -> Result<(), Box<dyn std::error::Error>>
{
    let root = unique_root("reopen")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let first_command = command(&layout, workspace_id(1), location_id(2), 10)?;
    let activity = {
        let mut store = WorkspaceStore::open(&layout, &first_command)?;
        let health = store.health()?;
        assert_eq!(health.schema_version(), CURRENT_SCHEMA_VERSION);
        assert_eq!(health.application_id(), WORKSPACE_APPLICATION_ID);
        assert_eq!(health.journal_mode().to_ascii_lowercase(), "wal");
        assert!(health.foreign_keys_enabled());
        assert!(health.synchronous_full());

        store.create_activity(&CreateActivity::new(
            activity_id(3),
            first_command.id(),
            WorkspaceRevision::INITIAL,
            timestamp(11)?,
        ))?
    };
    assert_eq!(activity.state(), ActivityState::Open);

    let proposed_id = workspace_id(99);
    let reopened =
        WorkspaceStore::open(&layout, command(&layout, proposed_id, location_id(2), 12)?)?;
    let workspace = reopened.workspace()?;
    assert_eq!(workspace.id(), first_command.id());
    assert_eq!(workspace.location_id(), first_command.location_id());
    assert_eq!(workspace.revision(), WorkspaceRevision::INITIAL);
    assert_eq!(
        reopened
            .get_activity(activity.id())?
            .as_ref()
            .map(forge_domain::RegisteredActivity::id),
        Some(activity.id())
    );
    assert_eq!(
        reopened.list_activities(ActivityListLimit::DEFAULT)?.len(),
        1
    );
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn activities_are_isolated_bounded_and_deterministically_ordered()
-> Result<(), Box<dyn std::error::Error>> {
    let root_a = unique_root("isolation-a")?;
    let root_b = unique_root("isolation-b")?;
    let layout_a = WorkspaceStateLayout::initialize(&root_a)?;
    let layout_b = WorkspaceStateLayout::initialize(&root_b)?;
    let command_a = command(&layout_a, workspace_id(10), location_id(11), 1)?;
    let command_b = command(&layout_b, workspace_id(20), location_id(21), 1)?;
    let mut store_a = WorkspaceStore::open(&layout_a, &command_a)?;
    let mut store_b = WorkspaceStore::open(&layout_b, &command_b)?;

    for (id, observed_at) in [
        (activity_id(1), 10_i64),
        (activity_id(2), 30),
        (activity_id(3), 20),
    ] {
        store_a.create_activity(&CreateActivity::new(
            id,
            command_a.id(),
            WorkspaceRevision::INITIAL,
            timestamp(observed_at)?,
        ))?;
    }
    store_b.create_activity(&CreateActivity::new(
        activity_id(4),
        command_b.id(),
        WorkspaceRevision::INITIAL,
        timestamp(40)?,
    ))?;

    let bounded = store_a.list_activities(ActivityListLimit::new(2)?)?;
    assert_eq!(
        bounded
            .iter()
            .map(forge_domain::RegisteredActivity::id)
            .collect::<Vec<_>>(),
        vec![activity_id(2), activity_id(3)]
    );
    assert_eq!(
        store_b.list_activities(ActivityListLimit::DEFAULT)?.len(),
        1
    );
    assert!(store_a.get_activity(activity_id(4))?.is_none());
    fs::remove_dir_all(root_a)?;
    fs::remove_dir_all(root_b)?;
    Ok(())
}

#[test]
fn activity_workspace_cas_and_rollback_are_typed() -> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("cas")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(30), location_id(31), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;

    let stale_create = store.create_activity(&CreateActivity::new(
        activity_id(32),
        workspace_command.id(),
        WorkspaceRevision::new(2)?,
        timestamp(2)?,
    ));
    assert!(matches!(
        stale_create,
        Err(WorkspaceStoreError::WorkspaceRevisionConflict {
            expected,
            actual
        }) if expected == WorkspaceRevision::new(2)? && actual == WorkspaceRevision::INITIAL
    ));
    assert!(
        store
            .list_activities(ActivityListLimit::DEFAULT)?
            .is_empty()
    );

    let activity = store.create_activity(&CreateActivity::new(
        activity_id(32),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(3)?,
    ))?;
    let stale_state = store.set_activity_state(&forge_domain::SetActivityState::new(
        activity.id(),
        ActivityRevision::new(2)?,
        ActivityState::Closed,
        timestamp(4)?,
    ));
    assert!(matches!(
        stale_state,
        Err(WorkspaceStoreError::ActivityRevisionConflict { .. })
    ));
    let current = store
        .get_activity(activity.id())?
        .ok_or("activity unexpectedly missing after stale CAS")?;
    assert_eq!(current.state(), ActivityState::Open);

    let updated = store.set_activity_state(&forge_domain::SetActivityState::new(
        activity.id(),
        ActivityRevision::INITIAL,
        ActivityState::Closed,
        timestamp(5)?,
    ))?;
    assert_eq!(updated.state(), ActivityState::Closed);
    assert_eq!(updated.revision(), ActivityRevision::new(2)?);

    let duplicate = store.create_activity(&CreateActivity::new(
        activity.id(),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(6)?,
    ));
    assert!(matches!(
        duplicate,
        Err(WorkspaceStoreError::ActivityIdConflict(id)) if id == activity.id()
    ));
    assert_eq!(store.list_activities(ActivityListLimit::DEFAULT)?.len(), 1);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn same_fingerprint_rename_rebinds_with_cas_and_preserves_id()
-> Result<(), Box<dyn std::error::Error>> {
    let parent = unique_root("rebind")?;
    let old_root = parent.join("old");
    let new_root = parent.join("new");
    fs::create_dir_all(&old_root)?;
    let old_layout = WorkspaceStateLayout::initialize(&old_root)?;
    let first = command(&old_layout, workspace_id(40), location_id(41), 10)?;
    let store = WorkspaceStore::open(&old_layout, &first)?;
    let old_fingerprint = old_layout.root_fingerprint()?;
    drop(store);
    fs::rename(&old_root, &new_root)?;

    let new_layout = WorkspaceStateLayout::initialize(&new_root)?;
    assert_eq!(new_layout.root_fingerprint()?, old_fingerprint);
    let reopened = WorkspaceStore::open(
        &new_layout,
        command(&new_layout, workspace_id(99), location_id(41), 20)?,
    )?;
    let workspace = reopened.workspace()?;
    assert_eq!(workspace.id(), first.id());
    assert_eq!(workspace.root().as_path(), new_layout.workspace_root());
    assert_eq!(workspace.revision(), WorkspaceRevision::new(2)?);
    fs::remove_dir_all(parent)?;
    Ok(())
}

#[test]
fn binding_conflicts_and_layout_mismatch_do_not_mutate() -> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("conflicts")?;
    let other_root = unique_root("other")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let first = command(&layout, workspace_id(50), location_id(51), 1)?;
    let store = WorkspaceStore::open(&layout, &first)?;
    let before = store.workspace()?;
    drop(store);

    let mut forged = first.clone();
    forged = EstablishWorkspace::new(
        forged.id(),
        forged.location_id(),
        forged.root().clone(),
        forge_domain::WorkspaceRootFingerprint::from_bytes([9; 16]),
        forged.observed_at(),
    );
    assert!(matches!(
        WorkspaceStore::open(&layout, &forged),
        Err(WorkspaceStoreError::LayoutFingerprintMismatch { .. })
    ));
    let reopened = WorkspaceStore::open(&layout, &first)?;
    assert_eq!(reopened.workspace()?, before);

    let wrong_location = command(&layout, workspace_id(999), location_id(999), 2)?;
    assert!(matches!(
        WorkspaceStore::open(&layout, &wrong_location),
        Err(WorkspaceStoreError::LocationBindingConflict { .. })
    ));
    let second_layout = WorkspaceStateLayout::initialize(&other_root)?;
    let other_command = command(&second_layout, workspace_id(70), location_id(71), 1)?;
    assert!(matches!(
        WorkspaceStore::open(&layout, &other_command),
        Err(WorkspaceStoreError::LayoutRootMismatch { .. })
    ));
    assert_eq!(WorkspaceStore::open(&layout, &first)?.workspace()?, before);

    fs::remove_dir_all(root)?;
    fs::remove_dir_all(other_root)?;
    Ok(())
}

#[test]
fn schema_ownership_future_and_damage_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let unowned_root = unique_root("unowned")?;
    let unowned_layout = WorkspaceStateLayout::initialize(&unowned_root)?;
    {
        let connection = Connection::open(unowned_layout.database_path())?;
        connection.execute("CREATE TABLE unrelated(value TEXT)", [])?;
    }
    assert!(matches!(
        WorkspaceStore::open(
            &unowned_layout,
            command(&unowned_layout, workspace_id(80), location_id(81), 1)?
        ),
        Err(WorkspaceStoreError::UnownedDatabase)
    ));

    let future_root = unique_root("future")?;
    let future_layout = WorkspaceStateLayout::initialize(&future_root)?;
    {
        let connection = Connection::open(future_layout.database_path())?;
        connection.pragma_update(None, "application_id", WORKSPACE_APPLICATION_ID)?;
        connection.pragma_update(None, "user_version", 99_i64)?;
    }
    assert!(matches!(
        WorkspaceStore::open(
            &future_layout,
            command(&future_layout, workspace_id(82), location_id(83), 1)?
        ),
        Err(WorkspaceStoreError::UnsupportedSchemaVersion { actual: 99, .. })
    ));

    let damaged_root = unique_root("damaged")?;
    let damaged_layout = WorkspaceStateLayout::initialize(&damaged_root)?;
    let damaged_command = command(&damaged_layout, workspace_id(84), location_id(85), 1)?;
    drop(WorkspaceStore::open(&damaged_layout, &damaged_command)?);
    {
        let connection = Connection::open(damaged_layout.database_path())?;
        connection.execute("DROP INDEX activities_workspace_updated_idx", [])?;
    }
    assert!(matches!(
        WorkspaceStore::open(&damaged_layout, &damaged_command),
        Err(WorkspaceStoreError::DamagedSchema { .. })
    ));

    fs::remove_dir_all(unowned_root)?;
    fs::remove_dir_all(future_root)?;
    fs::remove_dir_all(damaged_root)?;
    Ok(())
}

#[test]
fn main_database_path_shape_is_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    for (index, case) in ["symlink", "directory", "hardlink"].into_iter().enumerate() {
        let root = unique_root(case)?;
        let layout = WorkspaceStateLayout::initialize(&root)?;
        let database = layout.database_path();
        let result = match case {
            "symlink" => {
                let target = root.join("target.sqlite3");
                fs::write(&target, b"not-a-database")?;
                symlink(&target, &database)?;
                WorkspaceStore::open(
                    &layout,
                    command(
                        &layout,
                        workspace_id(160 + u128::try_from(index)?),
                        location_id(161 + u128::try_from(index)?),
                        1,
                    )?,
                )
            }
            "directory" => {
                fs::create_dir(&database)?;
                WorkspaceStore::open(
                    &layout,
                    command(
                        &layout,
                        workspace_id(160 + u128::try_from(index)?),
                        location_id(161 + u128::try_from(index)?),
                        1,
                    )?,
                )
            }
            "hardlink" => {
                let source = root.join("database-source.sqlite3");
                fs::write(&source, b"not-a-database")?;
                fs::hard_link(&source, &database)?;
                WorkspaceStore::open(
                    &layout,
                    command(
                        &layout,
                        workspace_id(160 + u128::try_from(index)?),
                        location_id(161 + u128::try_from(index)?),
                        1,
                    )?,
                )
            }
            _ => unreachable!(),
        };
        match case {
            "symlink" => assert!(matches!(
                result,
                Err(WorkspaceStoreError::DatabasePathSymlink(path)) if path == database
            )),
            "directory" => assert!(matches!(
                result,
                Err(WorkspaceStoreError::DatabasePathNotRegular(path)) if path == database
            )),
            "hardlink" => assert!(matches!(
                result,
                Err(WorkspaceStoreError::DatabasePathHardlink { path, links: 2 }) if path == database
            )),
            _ => unreachable!(),
        }
        fs::remove_dir_all(root)?;
    }
    Ok(())
}

#[test]
fn sqlite_sidecar_path_shape_is_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    for (index, case) in ["symlink", "directory", "hardlink"].into_iter().enumerate() {
        let root = unique_root(case)?;
        let layout = WorkspaceStateLayout::initialize(&root)?;
        let workspace_command = command(
            &layout,
            workspace_id(170 + u128::try_from(index)?),
            location_id(180 + u128::try_from(index)?),
            1,
        )?;
        let store = WorkspaceStore::open(&layout, &workspace_command)?;
        drop(store);
        let database = layout.database_path();
        let sidecar = super::sidecar_path(&database, "-wal");
        if sidecar.exists() {
            fs::remove_file(&sidecar)?;
        }
        let result = match case {
            "symlink" => {
                let target = root.join("target-wal");
                fs::write(&target, b"not-a-wal")?;
                symlink(&target, &sidecar)?;
                WorkspaceStore::open(&layout, &workspace_command)
            }
            "directory" => {
                fs::create_dir(&sidecar)?;
                WorkspaceStore::open(&layout, &workspace_command)
            }
            "hardlink" => {
                let source = root.join("source-wal");
                fs::write(&source, b"not-a-wal")?;
                fs::hard_link(&source, &sidecar)?;
                WorkspaceStore::open(&layout, &workspace_command)
            }
            _ => unreachable!(),
        };
        match case {
            "symlink" => assert!(matches!(
                result,
                Err(WorkspaceStoreError::DatabasePathSymlink(path)) if path == sidecar
            )),
            "directory" => assert!(matches!(
                result,
                Err(WorkspaceStoreError::DatabasePathNotRegular(path)) if path == sidecar
            )),
            "hardlink" => assert!(matches!(
                result,
                Err(WorkspaceStoreError::DatabasePathHardlink { path, links: 2 }) if path == sidecar
            )),
            _ => unreachable!(),
        }
        fs::remove_dir_all(root)?;
    }
    Ok(())
}

#[test]
fn long_lived_store_rejects_root_and_database_replacement() -> Result<(), Box<dyn std::error::Error>>
{
    let root = unique_root("long-lived-root")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(190), location_id(191), 1)?;
    let store = WorkspaceStore::open(&layout, &workspace_command)?;
    let moved_root = root.with_file_name(format!(
        "{}-moved",
        root.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("root")
    ));
    fs::rename(&root, &moved_root)?;
    fs::create_dir(&root)?;
    assert!(matches!(
        store.health(),
        Err(WorkspaceStoreError::StateRootMetadata { .. })
    ));
    drop(store);
    fs::remove_dir_all(&root)?;
    fs::remove_dir_all(&moved_root)?;

    let root = unique_root("long-lived-database")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(192), location_id(193), 1)?;
    let store = WorkspaceStore::open(&layout, &workspace_command)?;
    let replacement = root.join("replacement.sqlite3");
    fs::copy(layout.database_path(), &replacement)?;
    fs::rename(&replacement, layout.database_path())?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::DatabasePathChanged(path)) if path == layout.database_path()
    ));
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn state_root_symlink_to_original_is_rejected_even_when_database_inode_survives()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("state-root-symlink-original")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(194), location_id(195), 1)?;
    let store = WorkspaceStore::open(&layout, &workspace_command)?;
    let state_root = layout.state_root().to_path_buf();
    let moved_state_root = root.join(".heterarchy-forge.original");
    let database = layout.database_path();
    let database_identity = fs::metadata(&database)?.ino();
    fs::rename(&state_root, &moved_state_root)?;
    symlink(&moved_state_root, &state_root)?;
    assert_eq!(
        fs::metadata(moved_state_root.join("state.sqlite3"))?.ino(),
        database_identity
    );
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::StateRootSymlink(path)) if path == state_root
    ));
    fs::remove_file(&state_root)?;
    fs::rename(&moved_state_root, &state_root)?;
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn state_root_replacement_is_rejected_without_false_success()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("state-root-replacement")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(196), location_id(197), 1)?;
    let store = WorkspaceStore::open(&layout, &workspace_command)?;
    let state_root = layout.state_root().to_path_buf();
    let moved_state_root = root.join(".heterarchy-forge.replaced");
    fs::rename(&state_root, &moved_state_root)?;
    fs::create_dir(&state_root)?;
    assert!(matches!(
        store.health(),
        Err(WorkspaceStoreError::StateRootChanged(path)) if path == state_root
    ));
    fs::remove_dir(&state_root)?;
    fs::rename(&moved_state_root, &state_root)?;
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn dropped_uncommitted_transaction_does_not_reappear_after_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("rollback-reopen")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(200), location_id(201), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    {
        let transaction = store
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let id = activity_id(202).into_uuid().into_bytes();
        let workspace_id = workspace_command.id().into_uuid().into_bytes();
        transaction.execute(
            "INSERT INTO activities (
                activity_id, workspace_id, state, created_at_ms, updated_at_ms, revision,
                lease_revision
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id.as_slice(),
                workspace_id.as_slice(),
                1_i64,
                2_i64,
                2_i64,
                1_i64,
                1_i64
            ],
        )?;
    }
    drop(store);
    let reopened = WorkspaceStore::open(&layout, &workspace_command)?;
    assert!(
        reopened
            .list_activities(ActivityListLimit::DEFAULT)?
            .is_empty()
    );
    assert!(reopened.health()?.synchronous_full());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn nullable_activity_id_schema_is_rejected_before_any_row_decode()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("nullable-activity-schema")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let nullable_activity_sql =
        EXPECTED_ACTIVITIES_TABLE_SQL.replace(" PRIMARY KEY NOT NULL ", " PRIMARY KEY ");
    let connection = Connection::open(layout.database_path())?;
    connection.execute_batch(&format!(
        "PRAGMA application_id = {WORKSPACE_APPLICATION_ID};
         CREATE TABLE workspace (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            workspace_id BLOB NOT NULL UNIQUE CHECK(length(workspace_id) = 16),
            location_id BLOB NOT NULL CHECK(length(location_id) = 16),
            root_path BLOB NOT NULL,
            root_fingerprint BLOB NOT NULL CHECK(length(root_fingerprint) = 16),
            created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
            updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
            revision INTEGER NOT NULL CHECK(revision >= 1)
         );
         {nullable_activity_sql};
         CREATE INDEX activities_workspace_updated_idx
             ON activities(workspace_id, updated_at_ms DESC, activity_id DESC);
         PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"
    ))?;
    let workspace_command = command(&layout, workspace_id(150), location_id(151), 1)?;
    assert!(matches!(
        WorkspaceStore::open(&layout, &workspace_command),
        Err(WorkspaceStoreError::DamagedSchema { .. })
    ));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn native_non_utf8_root_and_persisted_bounds_fail_closed() -> Result<(), Box<dyn std::error::Error>>
{
    let parent = unique_root("native")?;
    let root = parent.join("root");
    fs::create_dir_all(&root)?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let command = command(&layout, workspace_id(90), location_id(91), 1)?;
    let store = WorkspaceStore::open(&layout, &command)?;
    assert_eq!(
        store.workspace()?.root().as_path().as_os_str().as_bytes(),
        layout.workspace_root().as_os_str().as_bytes()
    );

    let connection = Connection::open(layout.database_path())?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    let native_root = std::ffi::OsString::from_vec(b"/tmp/native-\xff".to_vec());
    connection.execute(
        "UPDATE workspace SET root_path = ?1 WHERE singleton = 1",
        params![native_root.as_bytes()],
    )?;
    assert_eq!(
        store.workspace()?.root().as_path().as_os_str().as_bytes(),
        native_root.as_bytes()
    );
    connection.execute(
        "UPDATE workspace SET root_path = ?1 WHERE singleton = 1",
        params![vec![b'x'; 4_097]],
    )?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::PersistedFieldTooLarge {
            field: "root_path",
            ..
        })
    ));

    fs::remove_dir_all(parent)?;
    Ok(())
}

#[test]
fn bounded_busy_write_has_no_partial_activity_row() -> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("busy-write")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(110), location_id(111), 1)?;
    let mut holder = WorkspaceStore::open(&layout, &workspace_command)?;
    let mut contender = open_with_timeout(&layout, &workspace_command, Duration::from_millis(50))?;
    let transaction = holder
        .connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let started = Instant::now();
    let result = contender.create_activity(&CreateActivity::new(
        activity_id(112),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(2)?,
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        result,
        Err(WorkspaceStoreError::Sqlite(rusqlite::Error::SqliteFailure(
            error,
            _
        ))) if matches!(error.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    ));
    drop(transaction);
    assert!(
        holder
            .list_activities(ActivityListLimit::DEFAULT)?
            .is_empty()
    );
    assert!(
        contender
            .list_activities(ActivityListLimit::DEFAULT)?
            .is_empty()
    );
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn independent_handles_reject_stale_activity_cas_without_overwrite()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("two-handles")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(120), location_id(121), 1)?;
    let mut first = WorkspaceStore::open(&layout, &workspace_command)?;
    let mut second = WorkspaceStore::open(&layout, &workspace_command)?;
    let activity = first.create_activity(&CreateActivity::new(
        activity_id(122),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(2)?,
    ))?;
    let committed = first.set_activity_state(&forge_domain::SetActivityState::new(
        activity.id(),
        ActivityRevision::INITIAL,
        ActivityState::Closed,
        timestamp(3)?,
    ))?;
    let stale = second.set_activity_state(&forge_domain::SetActivityState::new(
        activity.id(),
        ActivityRevision::INITIAL,
        ActivityState::Open,
        timestamp(4)?,
    ));
    assert!(matches!(
        stale,
        Err(WorkspaceStoreError::ActivityRevisionConflict {
            expected,
            actual,
            ..
        }) if expected == ActivityRevision::INITIAL && actual == committed.revision()
    ));
    let observed = second
        .get_activity(activity.id())?
        .ok_or("activity disappeared after stale CAS")?;
    assert_eq!(observed.state(), ActivityState::Closed);
    assert_eq!(observed.revision(), committed.revision());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn copied_state_fails_root_binding_without_mutation() -> Result<(), Box<dyn std::error::Error>> {
    let parent = unique_root("copied-state")?;
    let original_root = parent.join("original");
    let copy_root = parent.join("copy");
    fs::create_dir_all(&original_root)?;
    fs::create_dir_all(&copy_root)?;
    let original_layout = WorkspaceStateLayout::initialize(&original_root)?;
    let original_command = command(&original_layout, workspace_id(130), location_id(131), 1)?;
    let original = WorkspaceStore::open(&original_layout, &original_command)?;
    let original_workspace = original.workspace()?;
    drop(original);
    copy_directory(
        original_layout.state_root(),
        &copy_root.join(".heterarchy-forge"),
    )?;
    let copy_layout = WorkspaceStateLayout::initialize(&copy_root)?;
    assert_ne!(
        original_layout.root_fingerprint()?,
        copy_layout.root_fingerprint()?
    );
    let copy_command = command(&copy_layout, workspace_id(999), location_id(131), 2)?;
    assert!(matches!(
        WorkspaceStore::open(&copy_layout, &copy_command),
        Err(WorkspaceStoreError::WorkspaceRootBindingConflict { .. })
    ));
    let connection = Connection::open(copy_layout.database_path())?;
    let stored_id: Vec<u8> = connection.query_row(
        "SELECT workspace_id FROM workspace WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    let stored_root: Vec<u8> = connection.query_row(
        "SELECT root_path FROM workspace WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(stored_id, original_workspace.id().into_uuid().as_bytes());
    assert_eq!(
        stored_root,
        original_layout.workspace_root().as_os_str().as_bytes()
    );
    fs::remove_dir_all(parent)?;
    Ok(())
}

#[test]
fn health_rejects_mutated_sqlite_durability_policy() -> Result<(), Box<dyn std::error::Error>> {
    for (label, pragma, value) in [
        ("journal-mode", "journal_mode", "DELETE"),
        ("foreign-keys", "foreign_keys", "OFF"),
        ("synchronous", "synchronous", "NORMAL"),
    ] {
        let root = unique_root(label)?;
        let layout = WorkspaceStateLayout::initialize(&root)?;
        let workspace_command = command(&layout, workspace_id(140), location_id(141), 1)?;
        let store = WorkspaceStore::open(&layout, &workspace_command)?;
        store.connection.pragma_update(None, pragma, value)?;
        assert!(matches!(
            store.health(),
            Err(WorkspaceStoreError::UnhealthyConfiguration { setting, .. })
                if setting == pragma
        ));
        fs::remove_dir_all(root)?;
    }
    Ok(())
}

#[test]
fn malformed_persisted_workspace_and_activity_values_fail_before_decode()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, store, _) = store_with_activity("malformed-workspace-id")?;
    let connection = Connection::open(layout.database_path())?;
    connection.pragma_update(None, "foreign_keys", false)?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.execute(
        "UPDATE workspace SET workspace_id = zeroblob(15) WHERE singleton = 1",
        [],
    )?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::PersistedFieldLengthInvalid {
            field: "workspace_id",
            actual: 15,
            expected: 16
        })
    ));
    fs::remove_dir_all(root)?;

    let (root, layout, store, _) = store_with_activity("malformed-location-id")?;
    let connection = Connection::open(layout.database_path())?;
    connection.pragma_update(None, "foreign_keys", false)?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.execute(
        "UPDATE workspace SET location_id = zeroblob(15) WHERE singleton = 1",
        [],
    )?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::PersistedFieldLengthInvalid {
            field: "location_id",
            actual: 15,
            expected: 16
        })
    ));
    fs::remove_dir_all(root)?;

    let (root, layout, store, _) = store_with_activity("malformed-fingerprint")?;
    let connection = Connection::open(layout.database_path())?;
    connection.pragma_update(None, "foreign_keys", false)?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.execute(
        "UPDATE workspace SET root_fingerprint = zeroblob(15) WHERE singleton = 1",
        [],
    )?;
    assert!(matches!(
        store.workspace(),
        Err(WorkspaceStoreError::PersistedFieldLengthInvalid {
            field: "root_fingerprint",
            actual: 15,
            expected: 16
        })
    ));
    fs::remove_dir_all(root)?;

    let (root, layout, store, _) = store_with_activity("malformed-activity-id")?;
    let connection = Connection::open(layout.database_path())?;
    connection.pragma_update(None, "foreign_keys", false)?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.execute("UPDATE activities SET activity_id = zeroblob(15)", [])?;
    assert!(matches!(
        store.list_activities(ActivityListLimit::DEFAULT),
        Err(WorkspaceStoreError::PersistedFieldLengthInvalid {
            field: "activity_id",
            actual: 15,
            expected: 16
        })
    ));
    fs::remove_dir_all(root)?;

    let (root, layout, store, _) = store_with_activity("malformed-activity-workspace-id")?;
    let connection = Connection::open(layout.database_path())?;
    connection.pragma_update(None, "foreign_keys", false)?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.execute("UPDATE activities SET workspace_id = zeroblob(15)", [])?;
    assert!(matches!(
        store.list_activities(ActivityListLimit::DEFAULT),
        Err(WorkspaceStoreError::PersistedFieldLengthInvalid {
            field: "activity.workspace_id",
            actual: 15,
            expected: 16
        })
    ));
    fs::remove_dir_all(root)?;

    let (root, layout, store, _) = store_with_activity("malformed-activity-state")?;
    let connection = Connection::open(layout.database_path())?;
    connection.pragma_update(None, "foreign_keys", false)?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.execute("UPDATE activities SET state = 9", [])?;
    assert!(matches!(
        store.list_activities(ActivityListLimit::DEFAULT),
        Err(WorkspaceStoreError::CorruptRecord {
            field: "activity.state",
            ..
        })
    ));
    fs::remove_dir_all(root)?;

    Ok(())
}

#[test]
fn outdated_workspace_schemas_are_rejected_without_mutation()
-> Result<(), Box<dyn std::error::Error>> {
    for version in [1_i64, 8, 16] {
        let root = unique_root(&format!("outdated-schema-{version}"))?;
        let layout = WorkspaceStateLayout::initialize(&root)?;
        let workspace_command = command(
            &layout,
            workspace_id(0xA000 + u128::try_from(version)?),
            location_id(0xA100 + u128::try_from(version)?),
            1,
        )?;
        drop(WorkspaceStore::open(&layout, &workspace_command)?);

        let database = layout.database_path();
        let connection = Connection::open(&database)?;
        connection.pragma_update(None, "journal_mode", "DELETE")?;
        connection.pragma_update(None, "user_version", version)?;
        drop(connection);
        for sidecar in [
            super::sidecar_path(&database, "-wal"),
            super::sidecar_path(&database, "-shm"),
        ] {
            if sidecar.exists() {
                fs::remove_file(sidecar)?;
            }
        }

        let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
        assert!(matches!(
            WorkspaceStore::inspect_existing_read_only(&existing),
            Err(WorkspaceStoreError::OutdatedSchema {
                actual,
                current: CURRENT_SCHEMA_VERSION
            }) if actual == version
        ));
        assert!(matches!(
            WorkspaceStore::inspect_recovery_maintenance_lease_live_read_only(&existing),
            Err(WorkspaceStoreError::OutdatedSchema {
                actual,
                current: CURRENT_SCHEMA_VERSION
            }) if actual == version
        ));
        assert!(matches!(
            WorkspaceStore::open_existing(&existing),
            Err(WorkspaceStoreError::OutdatedSchema {
                actual,
                current: CURRENT_SCHEMA_VERSION
            }) if actual == version
        ));
        assert!(matches!(
            WorkspaceStore::open(&layout, &workspace_command),
            Err(WorkspaceStoreError::OutdatedSchema {
                actual,
                current: CURRENT_SCHEMA_VERSION
            }) if actual == version
        ));

        let connection = Connection::open(&database)?;
        let observed: i64 =
            connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        assert_eq!(observed, version);
        drop(connection);
        fs::remove_dir_all(root)?;
    }
    Ok(())
}

#[test]
fn goal_transition_appends_monotonic_semantic_events_atomically()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, layout, mut store, activity_id) = store_with_activity("semantic-events-flow")?;
    let workspace = store.workspace()?.id();
    let contract = |label: &str| -> Result<GoalContract, Box<dyn std::error::Error>> {
        Ok(GoalContract::new(
            GoalObjective::new(label.to_owned())?,
            vec![GoalStatement::new("The transition is durable".to_owned())?],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?)
    };

    // A representative authoritative transition appends exactly one event
    // and advances the high-water cursor with it.
    let first = RegisteredGoal::create(
        GoalId::from_uuid(Uuid::from_u128(0x5E50)),
        workspace,
        activity_id,
        contract("Emit durable semantic events")?,
        timestamp(10)?,
    );
    let _ = workspace_goals::insert_goal(&mut store.connection, &first)?;
    let page = store.semantic_events_page(workspace, 0, 64)?;
    assert_eq!(page.events().len(), 1);
    assert_eq!(page.events()[0].sequence(), 1);
    assert_eq!(
        page.events()[0].event().kind(),
        crate::SemanticEventKind::GoalCreated
    );
    assert_eq!(
        page.events()[0].event().subjects().goal_id,
        Some(first.id())
    );
    assert_eq!(page.events()[0].event().revision(), first.revision().get());
    assert_eq!(page.high_water(), 1);
    assert_eq!(page.retained_low(), 0);

    // A second transition appends with the next monotonic sequence, and
    // the after-cursor observes only the newer event.
    let second = RegisteredGoal::create(
        GoalId::from_uuid(Uuid::from_u128(0x5E51)),
        workspace,
        activity_id,
        contract("Emit a second durable event")?,
        timestamp(11)?,
    );
    let _ = workspace_goals::insert_goal(&mut store.connection, &second)?;
    let page = store.semantic_events_page(workspace, 1, 64)?;
    assert_eq!(page.events().len(), 1);
    assert_eq!(page.events()[0].sequence(), 2);
    assert_eq!(
        page.events()[0].event().subjects().goal_id,
        Some(second.id())
    );
    assert_eq!(page.high_water(), 2);
    assert!(matches!(
        store.semantic_events_page(workspace, 0, 0),
        Err(WorkspaceStoreError::SemanticEvents(
            crate::SemanticEventError::InvalidLimit { limit: 0 }
        ))
    ));
    let foreign = WorkspaceId::from_uuid(Uuid::from_u128(0x5E5F));
    assert!(matches!(
        store.semantic_events_page(foreign, 0, 64),
        Err(WorkspaceStoreError::SemanticEventsWorkspaceMismatch {
            expected,
            actual,
        }) if expected == workspace && actual == foreign
    ));

    // Atomicity: when the event append fails after the authoritative row
    // write, the whole caller transaction rolls back with it. Remove the
    // event-stream cursor while the bound store stays open, exactly like
    // the effect-fact rollback fixtures.
    let raw = Connection::open(layout.database_path())?;
    raw.execute_batch("DROP TABLE semantic_events_meta")?;
    drop(raw);
    let third = RegisteredGoal::create(
        GoalId::from_uuid(Uuid::from_u128(0x5E52)),
        workspace,
        activity_id,
        contract("Must never partially commit")?,
        timestamp(12)?,
    );
    assert!(
        workspace_goals::insert_goal(&mut store.connection, &third).is_err(),
        "a missing event-stream cursor must fail the transition closed"
    );
    let persisted = crate::workspace_goals::get_goal(&store.connection, third.id())?;
    assert!(persisted.is_none(), "rollback must remove the Goal row");
    let event_count: i64 =
        store
            .connection
            .query_row("SELECT COUNT(*) FROM semantic_events", [], |row| row.get(0))?;
    assert_eq!(event_count, 2, "rollback must not leave a partial event");
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn activity_bootstrap_is_idempotent_and_expiry_requires_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("activity-lease")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(410), location_id(411), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let owner_a = runtime_id(412);
    let owner_b = runtime_id(413);
    let id = activity_id(414);
    let first = store.bootstrap_activity(&BootstrapActivity::new(
        id,
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner_a,
        timestamp(100)?,
        timestamp(10)?,
    ))?;
    assert_eq!(first.lease_owner_id(), Some(owner_a));
    assert_eq!(first.lease_revision(), ActivityLeaseRevision::INITIAL);
    let idempotent = store.bootstrap_activity(&BootstrapActivity::new(
        id,
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner_a,
        timestamp(200)?,
        timestamp(20)?,
    ))?;
    assert_eq!(idempotent.lease_until(), Some(timestamp(100)?));
    assert_eq!(idempotent.lease_revision(), ActivityLeaseRevision::INITIAL);
    assert!(matches!(
        store.bootstrap_activity(&BootstrapActivity::new(
            id,
            workspace_command.id(),
            WorkspaceRevision::INITIAL,
            owner_b,
            timestamp(200)?,
            timestamp(20)?,
        )),
        Err(WorkspaceStoreError::AlreadyLive { id: actual, owner_id, .. })
            if actual == id && owner_id == owner_a
    ));
    let before_expired_retry = store.get_activity(id)?.ok_or("activity missing")?;
    assert!(matches!(
        store.bootstrap_activity(&BootstrapActivity::new(
            id,
            workspace_command.id(),
            WorkspaceRevision::INITIAL,
            owner_b,
            timestamp(300)?,
            timestamp(100)?,
        )),
        Err(WorkspaceStoreError::ExpiredRecoveryRequired {
            id: actual,
            lease_until,
            observed_at,
        }) if actual == id && lease_until == timestamp(100)? && observed_at == timestamp(100)?
    ));
    let after_expired_retry = store.get_activity(id)?.ok_or("activity missing")?;
    assert_eq!(after_expired_retry, before_expired_retry);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn lease_renew_release_close_and_expiry_reconcile_are_durable()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("activity-lifecycle")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(420), location_id(421), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let owner = runtime_id(422);
    let id = activity_id(423);
    let activity = store.bootstrap_activity(&BootstrapActivity::new(
        id,
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner,
        timestamp(100)?,
        timestamp(10)?,
    ))?;
    let renewed = store.renew_activity_lease(&RenewActivityLease::new(
        id,
        owner,
        activity.lease_revision(),
        timestamp(150)?,
        timestamp(20)?,
    ))?;
    assert_eq!(renewed.lease_until(), Some(timestamp(150)?));
    assert_eq!(renewed.lease_revision().get(), 2);
    assert!(matches!(
        store.renew_activity_lease(&RenewActivityLease::new(
            id,
            owner,
            ActivityLeaseRevision::INITIAL,
            timestamp(200)?,
            timestamp(30)?,
        )),
        Err(WorkspaceStoreError::LeaseRevisionConflict { .. })
    ));
    let released = store.release_activity_lease(&ReleaseActivityLease::new(
        id,
        owner,
        renewed.lease_revision(),
        timestamp(30)?,
    ))?;
    assert_eq!(released.state(), ActivityState::Open);
    assert_eq!(released.lease_owner_id(), None);
    assert_eq!(released.lease_revision().get(), 3);

    let resumed_owner = runtime_id(426);
    let resumed = store.bootstrap_activity(&BootstrapActivity::new(
        id,
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        resumed_owner,
        timestamp(200)?,
        timestamp(31)?,
    ))?;
    assert_eq!(resumed.state(), ActivityState::Open);
    assert_eq!(resumed.lease_owner_id(), Some(resumed_owner));
    assert_eq!(resumed.lease_until(), Some(timestamp(200)?));
    assert_eq!(resumed.lease_revision().get(), 4);

    let closed_id = activity_id(424);
    let closed = store.bootstrap_activity(&BootstrapActivity::new(
        closed_id,
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner,
        timestamp(200)?,
        timestamp(40)?,
    ))?;
    let closed = store.close_activity(&CloseActivity::new(
        closed_id,
        owner,
        closed.lease_revision(),
        timestamp(50)?,
    ))?;
    assert_eq!(closed.state(), ActivityState::Closed);
    assert_eq!(closed.lease_owner_id(), None);

    let expired_id = activity_id(425);
    store.bootstrap_activity(&BootstrapActivity::new(
        expired_id,
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner,
        timestamp(60)?,
        timestamp(51)?,
    ))?;
    let interrupted =
        store.reconcile_expired_activities(&ReconcileExpiredActivities::new(timestamp(60)?))?;
    assert_eq!(interrupted.len(), 1);
    assert_eq!(interrupted[0].id(), expired_id);
    assert_eq!(interrupted[0].state(), ActivityState::Interrupted);
    assert_eq!(interrupted[0].lease_owner_id(), None);
    assert!(matches!(
        store.bootstrap_activity(&BootstrapActivity::new(
            expired_id,
            workspace_command.id(),
            WorkspaceRevision::INITIAL,
            owner,
            timestamp(100)?,
            timestamp(70)?,
        )),
        Ok(activity) if activity.state() == ActivityState::Interrupted
    ));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn expired_activity_with_attached_session_participant_is_retained()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("activity-expired-participant")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(426), location_id(427), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let activity_id = activity_id(428);
    let owner = runtime_id(429);
    store.bootstrap_activity(&BootstrapActivity::new(
        activity_id,
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner,
        timestamp(10)?,
        timestamp(1)?,
    ))?;
    let participant = forge_domain::RegisteredAgentInstance::create_bound(
        AgentInstanceId::from_uuid(Uuid::from_u128(0x4261)),
        workspace_command.id(),
        activity_id,
        AgentSessionId::from_uuid(Uuid::from_u128(0x4262)),
        AgentDisplayName::new("Recovery participant".to_owned())?,
        AgentDeclaredRole::new("worker".to_owned())?,
        AgentTransportKind::Stdio,
        AuthenticatedPrincipal::TrustedStdio,
        timestamp(2)?,
    );
    crate::legacy_agent_seed::seed_agent(
        &store.connection,
        &participant,
        Some(forge_domain::AgentEventId::from_uuid(Uuid::from_u128(
            0x4263,
        ))),
    )?;
    assert!(
        store
            .reconcile_expired_activities(&ReconcileExpiredActivities::new(timestamp(20)?))?
            .is_empty()
    );
    let retained = store
        .get_activity(activity_id)?
        .ok_or("participant Activity missing")?;
    assert_eq!(retained.state(), ActivityState::Open);
    assert_eq!(retained.lease_owner_id(), Some(owner));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn lease_batches_are_bounded_ordered_single_transaction_and_restartable()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("lease-batch-128")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(460), location_id(461), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let owner = runtime_id(462);
    let mut activities = Vec::new();
    for index in 0..128_u128 {
        let activity = store.bootstrap_activity(&BootstrapActivity::new(
            activity_id(5_000 + index),
            workspace_command.id(),
            WorkspaceRevision::INITIAL,
            owner,
            timestamp(1_000)?,
            timestamp(10)?,
        ))?;
        activities.push(activity);
    }
    let renew_commands: Vec<_> = activities
        .iter()
        .rev()
        .enumerate()
        .map(|(index, activity)| {
            Ok(RenewActivityLease::new(
                activity.id(),
                owner,
                activity.lease_revision(),
                TimestampMillis::new(2_000 + i64::try_from(index).unwrap_or(i64::MAX))?,
                timestamp(20)?,
            ))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let transactions_before = store.batch_transaction_count();
    let renewed = store.renew_activity_leases(&renew_commands)?;
    assert_eq!(store.batch_transaction_count(), transactions_before + 1);
    assert_eq!(renewed.len(), 128);
    for (result, command) in renewed.iter().zip(&renew_commands) {
        assert_eq!(result.id(), command.id());
        assert_eq!(result.lease_until(), Some(command.lease_until()));
        assert_eq!(result.lease_revision().get(), 2);
    }

    let close_commands: Vec<_> = renewed
        .iter()
        .map(|activity| {
            Ok(CloseActivity::new(
                activity.id(),
                owner,
                activity.lease_revision(),
                timestamp(30)?,
            ))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let closed = store.close_owned_activities(&close_commands)?;
    assert_eq!(store.batch_transaction_count(), transactions_before + 2);
    assert_eq!(closed.len(), 128);
    assert!(closed.iter().all(|activity| {
        activity.state() == ActivityState::Closed && activity.lease_owner_id().is_none()
    }));
    drop(store);

    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    let list_limit = ActivityListLimit::new(128)?;
    let persisted = reopened.list_activities(list_limit)?;
    assert_eq!(persisted.len(), 128);
    assert!(
        persisted
            .iter()
            .all(|activity| activity.state() == ActivityState::Closed)
    );
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn lease_batch_preflight_conflict_rolls_back_every_update() -> Result<(), Box<dyn std::error::Error>>
{
    let root = unique_root("lease-batch-rollback")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(470), location_id(471), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let owner = runtime_id(472);
    let first = store.bootstrap_activity(&BootstrapActivity::new(
        activity_id(473),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner,
        timestamp(100)?,
        timestamp(10)?,
    ))?;
    let second = store.bootstrap_activity(&BootstrapActivity::new(
        activity_id(474),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner,
        timestamp(100)?,
        timestamp(10)?,
    ))?;
    let commands = [
        RenewActivityLease::new(
            first.id(),
            owner,
            first.lease_revision(),
            timestamp(200)?,
            timestamp(20)?,
        ),
        RenewActivityLease::new(
            second.id(),
            owner,
            ActivityLeaseRevision::INITIAL.checked_next()?,
            timestamp(300)?,
            timestamp(20)?,
        ),
    ];
    let before_count = store.batch_transaction_count();
    assert!(matches!(
        store.renew_activity_leases(&commands),
        Err(WorkspaceStoreError::LeaseRevisionConflict { id, .. }) if id == second.id()
    ));
    assert_eq!(store.batch_transaction_count(), before_count + 1);
    let first_after = store.get_activity(first.id())?.ok_or("first missing")?;
    let second_after = store.get_activity(second.id())?.ok_or("second missing")?;
    assert_eq!(first_after.lease_until(), first.lease_until());
    assert_eq!(first_after.lease_revision(), first.lease_revision());
    assert_eq!(second_after.lease_until(), second.lease_until());
    assert_eq!(second_after.lease_revision(), second.lease_revision());

    let owner_mismatch = [
        RenewActivityLease::new(
            first.id(),
            owner,
            first.lease_revision(),
            timestamp(200)?,
            timestamp(20)?,
        ),
        RenewActivityLease::new(
            second.id(),
            runtime_id(475),
            second.lease_revision(),
            timestamp(300)?,
            timestamp(20)?,
        ),
    ];
    let before_owner_count = store.batch_transaction_count();
    assert!(matches!(
        store.renew_activity_leases(&owner_mismatch),
        Err(WorkspaceStoreError::ActivityLeaseBatchOwnerMismatch { .. })
    ));
    assert_eq!(store.batch_transaction_count(), before_owner_count);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn busy_lease_batch_has_no_partial_update() -> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("lease-batch-busy")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(480), location_id(481), 1)?;
    let mut holder = WorkspaceStore::open(&layout, &workspace_command)?;
    let mut contender = open_with_timeout(&layout, &workspace_command, Duration::from_millis(50))?;
    let owner = runtime_id(482);
    let first = holder.bootstrap_activity(&BootstrapActivity::new(
        activity_id(483),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner,
        timestamp(100)?,
        timestamp(10)?,
    ))?;
    let second = holder.bootstrap_activity(&BootstrapActivity::new(
        activity_id(484),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        owner,
        timestamp(100)?,
        timestamp(10)?,
    ))?;
    let commands = [
        RenewActivityLease::new(
            first.id(),
            owner,
            first.lease_revision(),
            timestamp(200)?,
            timestamp(20)?,
        ),
        RenewActivityLease::new(
            second.id(),
            owner,
            second.lease_revision(),
            timestamp(300)?,
            timestamp(20)?,
        ),
    ];
    let transaction = holder
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let result = contender.renew_activity_leases(&commands);
    assert!(matches!(
        result,
        Err(WorkspaceStoreError::Sqlite(rusqlite::Error::SqliteFailure(error, _)))
            if matches!(error.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    ));
    drop(transaction);
    let first_after = holder.get_activity(first.id())?.ok_or("first missing")?;
    let second_after = holder.get_activity(second.id())?.ok_or("second missing")?;
    assert_eq!(first_after.lease_until(), first.lease_until());
    assert_eq!(second_after.lease_until(), second.lease_until());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn existing_open_rejects_missing_and_fresh_without_establishing()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("open-existing")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    assert!(matches!(
        WorkspaceStore::open_existing(&existing),
        Err(WorkspaceStoreError::MissingDatabase(_))
    ));
    let connection = Connection::open(layout.database_path())?;
    drop(connection);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    assert!(matches!(
        WorkspaceStore::open_existing(&existing),
        Err(WorkspaceStoreError::FreshDatabase)
    ));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn existing_open_restarts_live_leases_without_rebinding() -> Result<(), Box<dyn std::error::Error>>
{
    let root = unique_root("open-existing-restart")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(430), location_id(431), 1)?;
    let owner = runtime_id(432);
    let activity_id = activity_id(433);
    {
        let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
        store.bootstrap_activity(&BootstrapActivity::new(
            activity_id,
            workspace_command.id(),
            WorkspaceRevision::INITIAL,
            owner,
            timestamp(100)?,
            timestamp(10)?,
        ))?;
    }
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    let projection =
        reopened.list_activity_projections(ActivityListLimit::DEFAULT, timestamp(20)?)?;
    assert_eq!(projection.len(), 1);
    assert_eq!(
        projection[0].liveness(),
        forge_domain::ActivityLiveness::Live
    );
    assert_eq!(projection[0].activity().lease_owner_id(), Some(owner));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn read_only_inspection_preserves_database_sidecars_and_git_exclude()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("read-only-invariants")?;
    let git_status = Command::new(FORGE_GIT_PROGRAM)
        .args(["init", "--quiet"])
        .current_dir(&root)
        .status()?;
    assert!(git_status.success());
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(440), location_id(441), 1)?;
    {
        let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
        store.bootstrap_activity(&BootstrapActivity::new(
            activity_id(442),
            workspace_command.id(),
            WorkspaceRevision::INITIAL,
            runtime_id(443),
            timestamp(100)?,
            timestamp(10)?,
        ))?;
    }

    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let database = existing.database_path();
    let wal = {
        let mut value = database.as_os_str().to_os_string();
        value.push("-wal");
        PathBuf::from(value)
    };
    let shm = {
        let mut value = database.as_os_str().to_os_string();
        value.push("-shm");
        PathBuf::from(value)
    };
    let exclude = root.join(".git").join("info").join("exclude");
    let database_before = file_snapshot(&database)?;
    let wal_before = file_snapshot(&wal)?;
    let shm_before = file_snapshot(&shm)?;
    let exclude_before = file_snapshot(&exclude)?;
    let observed = WorkspaceStore::inspect_existing_read_only(&existing)?;
    assert_eq!(observed.id(), workspace_command.id());
    assert_eq!(file_snapshot(&database)?, database_before);
    assert_eq!(file_snapshot(&wal)?, wal_before);
    assert_eq!(file_snapshot(&shm)?, shm_before);
    assert_eq!(file_snapshot(&exclude)?, exclude_before);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn read_only_inspection_with_active_wal_preserves_sidecar_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("read-only-active-wal")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(450), location_id(451), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    store.create_activity(&CreateActivity::new(
        activity_id(452),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(2)?,
    ))?;
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let database = existing.database_path();
    let wal = PathBuf::from(format!("{}-wal", database.display()));
    let shm = PathBuf::from(format!("{}-shm", database.display()));
    let wal_before = file_snapshot(&wal)?;
    let shm_before = file_snapshot(&shm)?;
    assert!(wal_before.is_some());
    assert!(shm_before.is_some());
    let result = WorkspaceStore::inspect_existing_read_only(&existing);
    assert!(
        matches!(&result, Err(WorkspaceStoreError::ReadOnlyWalActive { .. })),
        "unexpected read-only result: {result:?}"
    );
    assert_eq!(file_snapshot(&wal)?, wal_before);
    assert_eq!(file_snapshot(&shm)?, shm_before);
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn open_existing_rebases_sidecars_created_after_preopen_observation()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("open-existing-sidecar-race")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(460), location_id(461), 1)?;
    drop(WorkspaceStore::open(&layout, &workspace_command)?);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let observed_at = timestamp(2)?;
    let mut anchor = None;

    let root_fingerprint = existing.root_fingerprint()?;
    let gate = forge_workspace::WorkspaceStateSharedGate::acquire(
        existing.workspace_root(),
        root_fingerprint,
    )?;
    let reopened = WorkspaceStore::open_existing_with_timeout_and_gate(
        &existing,
        BUSY_TIMEOUT,
        Some(gate),
        || {
            let mut concurrent = WorkspaceStore::open_existing(&existing)?;
            concurrent.create_activity(&CreateActivity::new(
                activity_id(462),
                workspace_command.id(),
                WorkspaceRevision::INITIAL,
                observed_at,
            ))?;
            anchor = Some(concurrent);
            Ok(())
        },
    )?;

    assert_eq!(reopened.workspace()?.id(), workspace_command.id());
    assert!(anchor.is_some());
    drop(reopened);
    drop(anchor);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn live_read_only_identity_remains_available_during_concurrent_wal_writes()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("live-identity-concurrent-wal")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(470), location_id(471), 1)?;
    drop(WorkspaceStore::open(&layout, &workspace_command)?);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let activity_writes = (0_u128..32)
        .map(|serial| {
            Ok((
                activity_id(0xD100 + serial),
                timestamp(10 + i64::try_from(serial)?)?,
            ))
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    let barrier = Arc::new(Barrier::new(2));
    let writer_barrier = Arc::clone(&barrier);
    let writer_layout = existing.clone();
    let writer_workspace_id = workspace_command.id();
    // The writer reports its open outcome before the rendezvous: a
    // pre-barrier failure must surface as a test error, never as an
    // unbounded barrier wait.
    let (opened_sender, opened_receiver) = std::sync::mpsc::sync_channel::<bool>(1);
    let writer_thread = thread::spawn(move || -> Result<(), WorkspaceStoreError> {
        let mut store = match WorkspaceStore::open_existing(&writer_layout) {
            Ok(store) => store,
            Err(error) => {
                let _ignored = opened_sender.send(false);
                return Err(error);
            }
        };
        let _ignored = opened_sender.send(true);
        writer_barrier.wait();
        for (activity_id, observed_at) in activity_writes {
            store.create_activity(&CreateActivity::new(
                activity_id,
                writer_workspace_id,
                WorkspaceRevision::INITIAL,
                observed_at,
            ))?;
        }
        Ok(())
    });

    match opened_receiver.recv() {
        Ok(true) => {}
        // The writer failed or panicked before the rendezvous; surface
        // its real outcome instead of waiting on a barrier it will
        // never reach.
        Ok(false) | Err(_) => {
            return writer_thread
                .join()
                .map_err(|_| "WAL writer panicked before the rendezvous")?
                .map_err(Into::into);
        }
    }
    barrier.wait();
    for _ in 0..32 {
        let identity = WorkspaceStore::inspect_existing_identity_live_read_only(&existing)?;
        assert_eq!(identity.id(), workspace_command.id());
    }
    writer_thread.join().map_err(|_| "WAL writer panicked")??;
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn doctor_read_only_reports_health_and_preserves_active_wal_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("doctor-healthy-wal")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xD001), location_id(0xD002), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let _activity = store.create_activity(&CreateActivity::new(
        activity_id(0xD003),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(2)?,
    ))?;
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let database = existing.database_path();
    let wal = super::sidecar_path(&database, "-wal");
    let shm = super::sidecar_path(&database, "-shm");
    let database_before = file_snapshot(&database)?;
    let wal_before = file_snapshot(&wal)?;
    let shm_before = file_snapshot(&shm)?;
    assert!(wal_before.is_some());
    assert!(shm_before.is_some());

    let identity = WorkspaceStore::inspect_existing_identity_read_only(&existing)?;
    assert_eq!(identity.id(), workspace_command.id());
    assert_eq!(identity.location_id(), workspace_command.location_id());
    assert_eq!(identity.revision(), WorkspaceRevision::INITIAL);
    assert_eq!(file_snapshot(&database)?, database_before);
    assert_eq!(file_snapshot(&wal)?, wal_before);
    assert_eq!(file_snapshot(&shm)?, shm_before);

    let (report, source) = WorkspaceStore::doctor_existing_read_only_observed(&existing)?;
    assert!(source.is_unchanged(&existing));
    assert_eq!(report.schema_version(), CURRENT_SCHEMA_VERSION);
    assert_eq!(report.application_id(), WORKSPACE_APPLICATION_ID);
    assert_eq!(report.location_id(), workspace_command.location_id());
    assert_eq!(report.workspace_id(), workspace_command.id());
    assert_eq!(report.workspace_revision(), WorkspaceRevision::INITIAL);
    assert_eq!(report.quick_check(), WorkspaceDoctorIntegrity::Passed);
    assert_eq!(report.foreign_key_check(), WorkspaceDoctorIntegrity::Passed);
    assert_eq!(report.stale_executions().count(), 0);
    assert!(!report.stale_executions().truncated());
    assert!(report.diff_references().references().is_empty());
    assert!(!report.diff_references().truncated());
    assert_eq!(report.outcome(), WorkspaceDoctorOutcome::Healthy);
    assert_eq!(file_snapshot(&database)?, database_before);
    assert_eq!(file_snapshot(&wal)?, wal_before);
    assert_eq!(file_snapshot(&shm)?, shm_before);

    store.create_activity(&CreateActivity::new(
        activity_id(0xD00A),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(20)?,
    ))?;
    assert!(
        !source.is_unchanged(&existing),
        "Doctor source observation must reject a later durable Workspace write"
    );

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn doctor_read_only_promotes_missing_current_dag_head_to_damaged()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("doctor-dag-missing-head")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xD004), location_id(0xD014), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let goal_activity = store.create_activity(&CreateActivity::new(
        activity_id(0xD015),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(9)?,
    ))?;
    let attribution =
        insert_file_test_goal(&mut store, workspace_command.id(), goal_activity.id())?;
    store.connection.execute(
        "DELETE FROM goal_dag_heads WHERE goal_id = ?1",
        params![attribution.goal().goal_id().into_uuid().as_bytes()],
    )?;
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;

    let report = WorkspaceStore::doctor_existing_read_only(&existing)?;
    assert_eq!(report.outcome(), WorkspaceDoctorOutcome::Damaged);
    assert!(report.dag_semantics().is_damaged());
    assert!(report.dag_semantics().findings().iter().any(|finding| {
        finding.goal_id() == attribution.goal().goal_id()
            && finding.dag_revision().is_none()
            && finding.state() == crate::DagDoctorState::Damaged(crate::DagDoctorIssue::MissingHead)
    }));

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn doctor_read_only_uses_immutable_main_database_without_creating_sidecars()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("doctor-immutable-main")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xD005), location_id(0xD006), 1)?;
    let store = WorkspaceStore::open(&layout, &workspace_command)?;
    drop(store);
    let database = layout.database_path();
    let wal = super::sidecar_path(&database, "-wal");
    let shm = super::sidecar_path(&database, "-shm");
    if wal.exists() {
        fs::remove_file(&wal)?;
    }
    if shm.exists() {
        fs::remove_file(&shm)?;
    }
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let database_before = file_snapshot(&database)?;
    let report = WorkspaceStore::doctor_existing_read_only(&existing)?;
    assert_eq!(report.outcome(), WorkspaceDoctorOutcome::Healthy);
    assert_eq!(report.quick_check(), WorkspaceDoctorIntegrity::Passed);
    assert_eq!(report.foreign_key_check(), WorkspaceDoctorIntegrity::Passed);
    assert_eq!(file_snapshot(&database)?, database_before);
    assert!(!wal.exists());
    assert!(!shm.exists());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn doctor_detects_stale_execution_and_restore_without_mutation()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("doctor-stale")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xD010), location_id(0xD011), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let activity = store.create_activity(&CreateActivity::new(
        activity_id(0xD012),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(2)?,
    ))?;
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let execution_id = insert_stale_doctor_records(&mut store, &workspace_command, &activity)?;

    let execution_before: (i64, i64) = store.connection.query_row(
        "SELECT state, revision FROM executions WHERE execution_id = ?1",
        params![execution_id.as_bytes()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let database_before = file_snapshot(&existing.database_path())?;
    let wal_before = file_snapshot(&super::sidecar_path(&existing.database_path(), "-wal"))?;
    let shm_before = file_snapshot(&super::sidecar_path(&existing.database_path(), "-shm"))?;

    let report = WorkspaceStore::doctor_existing_read_only(&existing)?;
    assert_eq!(report.quick_check(), WorkspaceDoctorIntegrity::Passed);
    assert_eq!(report.foreign_key_check(), WorkspaceDoctorIntegrity::Passed);
    assert_eq!(report.stale_executions().count(), 1);
    assert!(!report.stale_executions().truncated());
    assert_eq!(report.outcome(), WorkspaceDoctorOutcome::RecoveryRequired);
    assert_eq!(
        store.connection.query_row(
            "SELECT state, revision FROM executions WHERE execution_id = ?1",
            params![execution_id.as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?,
        execution_before
    );
    assert_eq!(file_snapshot(&existing.database_path())?, database_before);
    assert_eq!(
        file_snapshot(&super::sidecar_path(&existing.database_path(), "-wal"))?,
        wal_before
    );
    assert_eq!(
        file_snapshot(&super::sidecar_path(&existing.database_path(), "-shm"))?,
        shm_before
    );

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn doctor_stale_counts_are_bounded_and_deterministic() -> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("doctor-bound")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xD020), location_id(0xD021), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let activity = store.create_activity(&CreateActivity::new(
        activity_id(0xD022),
        workspace_command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(2)?,
    ))?;
    let transaction = store
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    for index in 0..257_u128 {
        let id = Uuid::from_u128(0xD100 + index);
        transaction.execute(
            "INSERT INTO executions (
                execution_id, workspace_id, activity_id, state, mode, request_digest,
                cwd, timeout_ms, output_limit, workspace_read, workspace_write, network,
                created_at_ms, updated_at_ms, revision
             ) VALUES (?1, ?2, ?3, 0, 0, ?4, NULL, 1000, 16, 1, 0, 0, ?5, ?5, 1)",
            params![
                id.as_bytes(),
                workspace_command.id().into_uuid().as_bytes(),
                activity.id().into_uuid().as_bytes(),
                [7_u8; 32].as_slice(),
                i64::try_from(index)?,
            ],
        )?;
    }
    transaction.commit()?;
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let first = WorkspaceStore::doctor_existing_read_only(&existing)?;
    let second = WorkspaceStore::doctor_existing_read_only(&existing)?;
    assert_eq!(first.stale_executions().count(), 256);
    assert!(first.stale_executions().truncated());
    assert_eq!(first.outcome(), WorkspaceDoctorOutcome::RecoveryRequired);
    assert_eq!(first, second);
    assert_eq!(
        store
            .connection
            .query_row("SELECT COUNT(*) FROM executions", [], |row| {
                row.get::<_, i64>(0)
            })?,
        257
    );

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn doctor_snapshot_disk_budget_is_explicit_and_overflow_safe() {
    assert!(validate_doctor_snapshot_size(MAX_DOCTOR_SNAPSHOT_BYTES, 0).is_ok());
    assert!(matches!(
        validate_doctor_snapshot_size(MAX_DOCTOR_SNAPSHOT_BYTES, 1),
        Err(WorkspaceStoreError::DoctorSnapshotTooLarge {
            actual,
            maximum: MAX_DOCTOR_SNAPSHOT_BYTES,
        }) if actual == MAX_DOCTOR_SNAPSHOT_BYTES + 1
    ));
    assert!(matches!(
        validate_doctor_snapshot_size(u64::MAX, 1),
        Err(WorkspaceStoreError::DoctorSnapshotTooLarge {
            actual: u64::MAX,
            maximum: MAX_DOCTOR_SNAPSHOT_BYTES,
        })
    ));
}

#[test]
fn doctor_reports_foreign_key_violation_without_exposing_row_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("doctor-foreign-key")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xD030), location_id(0xD031), 1)?;
    let store = WorkspaceStore::open(&layout, &workspace_command)?;
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let connection = Connection::open(existing.database_path())?;
    connection.pragma_update(None, "foreign_keys", false)?;
    connection.execute(
        "INSERT INTO activities (
            activity_id, workspace_id, state, created_at_ms, updated_at_ms, revision,
            lease_owner_id, lease_until_ms, lease_revision
         ) VALUES (?1, zeroblob(16), 1, 1, 1, 1, NULL, NULL, 1)",
        params![Uuid::from_u128(0xD032).as_bytes()],
    )?;
    drop(connection);
    let report = WorkspaceStore::doctor_existing_read_only(&existing)?;
    assert_eq!(report.quick_check(), WorkspaceDoctorIntegrity::Passed);
    assert_eq!(report.foreign_key_check(), WorkspaceDoctorIntegrity::Failed);
    assert_eq!(report.outcome(), WorkspaceDoctorOutcome::Damaged);
    assert_eq!(
        store
            .connection
            .query_row("SELECT COUNT(*) FROM activities", [], |row| {
                row.get::<_, i64>(0)
            })?,
        1
    );
    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn doctor_rejects_partial_sidecars_and_old_schema_without_mutation()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("doctor-sidecar-schema")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xD040), location_id(0xD041), 1)?;
    let store = WorkspaceStore::open(&layout, &workspace_command)?;
    drop(store);
    let database = layout.database_path();
    let wal = super::sidecar_path(&database, "-wal");
    let shm = super::sidecar_path(&database, "-shm");
    if wal.exists() {
        fs::remove_file(&wal)?;
    }
    if shm.exists() {
        fs::remove_file(&shm)?;
    }
    fs::write(&wal, b"not-a-wal")?;
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    assert!(matches!(
        WorkspaceStore::doctor_existing_read_only(&existing),
        Err(WorkspaceStoreError::DatabaseSidecarPairMismatch { .. })
    ));
    fs::remove_file(&wal)?;

    let connection = Connection::open(&database)?;
    connection.execute_batch(
        "PRAGMA journal_mode = DELETE;
         DROP TABLE recovery_maintenance;
         DROP TABLE goal_dag_node_lineage;
         DROP TABLE goal_dag_node_evidence_refs;
         DROP TABLE goal_dag_node_acceptance;
         DROP TABLE goal_dag_edges;
         DROP TABLE goal_dag_nodes;
         DROP TABLE goal_dag_heads;
         DROP TABLE goal_dag_revisions;
         PRAGMA user_version = 9;",
    )?;
    drop(connection);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    assert!(matches!(
        WorkspaceStore::doctor_existing_read_only(&existing),
        Err(WorkspaceStoreError::OutdatedSchema {
            actual: 9,
            current: CURRENT_SCHEMA_VERSION
        })
    ));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn malformed_lease_columns_fail_closed_before_projection() -> Result<(), Box<dyn std::error::Error>>
{
    let (root, layout, store, activity_id) = store_with_activity("malformed-lease")?;
    let connection = Connection::open(layout.database_path())?;
    connection.pragma_update(None, "ignore_check_constraints", true)?;
    connection.execute(
        "UPDATE activities SET lease_owner_id = zeroblob(15), lease_until_ms = 10
         WHERE activity_id = ?1",
        params![activity_id.into_uuid().as_bytes().as_slice()],
    )?;
    assert!(matches!(
        store.list_activities(ActivityListLimit::DEFAULT),
        Err(WorkspaceStoreError::PersistedFieldLengthInvalid {
            field: "activity.lease_owner_id",
            actual: 15,
            expected: 16
        })
    ));
    connection.execute(
        "UPDATE activities SET lease_owner_id = zeroblob(16), lease_until_ms = -1
         WHERE activity_id = ?1",
        params![activity_id.into_uuid().as_bytes().as_slice()],
    )?;
    assert!(matches!(
        store.list_activities(ActivityListLimit::DEFAULT),
        Err(WorkspaceStoreError::CorruptRecord {
            field: "activity.lease_until_ms",
            ..
        })
    ));
    connection.execute(
        "UPDATE activities SET lease_owner_id = zeroblob(16), lease_until_ms = 10,
            lease_revision = 0 WHERE activity_id = ?1",
        params![activity_id.into_uuid().as_bytes().as_slice()],
    )?;
    assert!(matches!(
        store.list_activities(ActivityListLimit::DEFAULT),
        Err(WorkspaceStoreError::CorruptRecord {
            field: "activity.lease_revision",
            ..
        })
    ));
    connection.execute(
        "UPDATE activities SET lease_owner_id = zeroblob(16), lease_until_ms = NULL,
            lease_revision = 1 WHERE activity_id = ?1",
        params![activity_id.into_uuid().as_bytes().as_slice()],
    )?;
    assert!(matches!(
        store.list_activities(ActivityListLimit::DEFAULT),
        Err(WorkspaceStoreError::CorruptRecord {
            field: "activity.lease",
            ..
        })
    ));
    fs::remove_dir_all(root)?;
    Ok(())
}

// Keep the complete admitted-effect and terminal-evidence scenario together.

#[test]
fn state_removal_rejects_residual_execution_after_activity_closure()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("state-removal-execution-blocker")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let command = command(&layout, workspace_id(0xE0D0), location_id(0xE0D1), 1)?;
    let mut store = WorkspaceStore::open(&layout, &command)?;
    let activity = store.create_activity(&CreateActivity::new(
        activity_id(0xE0D2),
        command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(2)?,
    ))?;
    // Adversarial recovery residue: a terminal Activity must not hide an
    // independently nonterminal execution. Reuse the canonical stale-record fixture.
    insert_stale_doctor_records(&mut store, &command, &activity)?;
    store.set_activity_state(&forge_domain::SetActivityState::new(
        activity.id(),
        activity.revision(),
        ActivityState::Closed,
        timestamp(3)?,
    ))?;
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("missing layout")?;
    let gate = WorkspaceStateExclusiveGate::acquire(
        existing.workspace_root(),
        existing.root_fingerprint()?,
    )?;
    assert!(matches!(
        WorkspaceStore::preflight_state_removal_under_exclusive(
            &existing,
            &gate,
            command.location_id()
        ),
        Err(WorkspaceStoreError::StateRemovalBlocked(
            WorkspaceStateRemovalBlocker::ActiveExecution
        ))
    ));
    drop(gate);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn state_removal_rejects_expired_unreleased_writer_after_activity_closure()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("state-removal-writer-blocker")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let command = command(&layout, workspace_id(0xE0E0), location_id(0xE0E1), 1)?;
    let mut store = WorkspaceStore::open(&layout, &command)?;
    let activity = store.create_activity(&CreateActivity::new(
        activity_id(0xE0E2),
        command.id(),
        WorkspaceRevision::INITIAL,
        timestamp(2)?,
    ))?;
    let agent = Uuid::from_u128(0xE0E3);
    let lease = Uuid::from_u128(0xE0E4);
    // A deliberately stale durable lease remains a deletion fence. These
    // rows obey the current schema and foreign keys, with no authority inferred from time.
    store.connection.execute(
        "INSERT INTO agent_instances (
        agent_id, workspace_id, activity_id, display_name, declared_role,
        transport_kind, principal_kind, principal_id, attachment_state,
        focus_goal_id, focus_goal_revision, focus_dag_revision, focus_node_id,
        focus_node_revision, created_at_ms, updated_at_ms, revision
    ) VALUES (?1, ?2, ?3, 'Writer', 'worker', 0, 0, NULL, 0,
        NULL, NULL, NULL, NULL, NULL, 1, 1, 1)",
        params![
            agent.as_bytes(),
            command.id().into_uuid().as_bytes(),
            activity.id().into_uuid().as_bytes()
        ],
    )?;
    store.connection.execute(
        "INSERT INTO writer_leases (
        lease_id, workspace_id, activity_id, agent_id, state, acquired_at_ms,
        updated_at_ms, lease_until_ms, revision
    ) VALUES (?1, ?2, ?3, ?4, 0, 1, 1, 2, 1)",
        params![
            lease.as_bytes(),
            command.id().into_uuid().as_bytes(),
            activity.id().into_uuid().as_bytes(),
            agent.as_bytes()
        ],
    )?;
    store.connection.execute(
        "INSERT INTO writer_lease_scope_entries
        (lease_id, ordinal, scope_kind, relative_path) VALUES (?1, 0, 0, ?2)",
        params![lease.as_bytes(), b"source.rs".as_slice()],
    )?;
    store.set_activity_state(&forge_domain::SetActivityState::new(
        activity.id(),
        activity.revision(),
        ActivityState::Closed,
        timestamp(3)?,
    ))?;
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("missing layout")?;
    let gate = WorkspaceStateExclusiveGate::acquire(
        existing.workspace_root(),
        existing.root_fingerprint()?,
    )?;
    assert!(matches!(
        WorkspaceStore::preflight_state_removal_under_exclusive(
            &existing,
            &gate,
            command.location_id()
        ),
        Err(WorkspaceStoreError::StateRemovalBlocked(
            WorkspaceStateRemovalBlocker::ActiveWriterLease
        ))
    ));
    drop(gate);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn state_removal_preflight_rejects_an_owned_recovery_lease()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("state-removal-recovery-blocker")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xE0F0), location_id(0xE0F1), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let command = ClaimRecoveryLease::new(
        workspace_command.id(),
        runtime_id(0xE0F2),
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(1)?,
    )?;
    assert_eq!(
        store.claim_recovery_maintenance_lease(command)?.status(),
        RecoveryLeaseClaimStatus::Acquired
    );
    drop(store);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("missing layout")?;
    let gate = WorkspaceStateExclusiveGate::acquire(
        existing.workspace_root(),
        existing.root_fingerprint()?,
    )?;
    assert!(matches!(
        WorkspaceStore::preflight_state_removal_under_exclusive(
            &existing,
            &gate,
            workspace_command.location_id(),
        ),
        Err(WorkspaceStoreError::StateRemovalBlocked(
            WorkspaceStateRemovalBlocker::RecoveryMaintenanceLease
        ))
    ));
    drop(gate);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn recovery_expired_takeover_persists_new_owner_epoch_and_revision()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("recovery-expired-takeover")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xE100), location_id(0xE101), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;

    let first = ClaimRecoveryLease::new(
        workspace_command.id(),
        runtime_id(0xE102),
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(1)?,
    )?;
    let first = store.claim_recovery_maintenance_lease(first)?;
    assert_eq!(first.status(), RecoveryLeaseClaimStatus::Acquired);
    assert_eq!(first.lease().epoch().get(), 1);
    assert_eq!(first.lease().revision().get(), 2);
    assert_eq!(first.lease().lease_until(), Some(timestamp(1_001)?));

    let takeover = ClaimRecoveryLease::new(
        workspace_command.id(),
        runtime_id(0xE103),
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(1_001)?,
    )?;
    let takeover = store.claim_recovery_maintenance_lease(takeover)?;
    assert_eq!(takeover.status(), RecoveryLeaseClaimStatus::Acquired);
    assert_eq!(takeover.lease().owner_id(), Some(runtime_id(0xE103)));
    assert_eq!(takeover.lease().epoch().get(), 2);
    assert_eq!(takeover.lease().revision().get(), 3);
    assert_eq!(takeover.lease().lease_until(), Some(timestamp(2_001)?));
    assert_eq!(
        store.get_recovery_maintenance_lease()?,
        takeover.lease().clone()
    );

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn recovery_lease_claim_sqlite_commit_failure_is_unknown() -> Result<(), Box<dyn std::error::Error>>
{
    let root = unique_root("recovery-claim-commit-unknown")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xE120), location_id(0xE121), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    install_recovery_commit_failure_guard(&store)?;

    let claim = ClaimRecoveryLease::new(
        workspace_command.id(),
        runtime_id(0xE122),
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(1)?,
    )?;
    let outcome = store.claim_recovery_maintenance_lease(claim);
    assert_recovery_commit_unknown(outcome);
    assert!(store.get_recovery_maintenance_lease()?.is_released());

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn recovery_lease_renew_sqlite_commit_failure_is_unknown() -> Result<(), Box<dyn std::error::Error>>
{
    let root = unique_root("recovery-renew-commit-unknown")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xE130), location_id(0xE131), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let owner = runtime_id(0xE132);
    let acquired = store.claim_recovery_maintenance_lease(ClaimRecoveryLease::new(
        workspace_command.id(),
        owner,
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(1)?,
    )?)?;
    install_recovery_commit_failure_guard(&store)?;

    let renew = forge_domain::RenewRecoveryLease::new(
        workspace_command.id(),
        owner,
        acquired.lease().epoch(),
        acquired.lease().revision(),
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(500)?,
    )?;
    assert_recovery_commit_unknown(store.renew_recovery_maintenance_lease(renew));
    assert_eq!(
        store.get_recovery_maintenance_lease()?,
        acquired.lease().clone()
    );

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn recovery_lease_release_sqlite_commit_failure_is_unknown()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("recovery-release-commit-unknown")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xE140), location_id(0xE141), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let owner = runtime_id(0xE142);
    let acquired = store.claim_recovery_maintenance_lease(ClaimRecoveryLease::new(
        workspace_command.id(),
        owner,
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(1)?,
    )?)?;
    install_recovery_commit_failure_guard(&store)?;

    let release = forge_domain::ReleaseRecoveryLease::new(
        workspace_command.id(),
        owner,
        acquired.lease().epoch(),
        acquired.lease().revision(),
        timestamp(500)?,
    );
    assert_recovery_commit_unknown(store.release_recovery_maintenance_lease(release));
    assert_eq!(
        store.get_recovery_maintenance_lease()?,
        acquired.lease().clone()
    );

    drop(store);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn recovery_lease_post_commit_binding_failure_requires_reopen_readback()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("recovery-post-commit-binding-unknown")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xE150), location_id(0xE151), 1)?;
    let mut store = WorkspaceStore::open(&layout, &workspace_command)?;
    let original_identity = store.database_identity;
    let owner = runtime_id(0xE152);
    let claim = ClaimRecoveryLease::new(
        workspace_command.id(),
        owner,
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(1)?,
    )?;
    let outcome = store.claim_recovery_maintenance_lease_with_hook(claim, |store| {
        store.database_identity.inode ^= 1;
    });
    assert!(matches!(
        outcome,
        Err(WorkspaceStoreError::RecoveryMaintenanceLeaseCommittedUnconfirmed { .. })
    ));
    store.database_identity = original_identity;
    drop(store);

    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let reopened = WorkspaceStore::open_existing(&existing)?;
    let persisted = reopened.get_recovery_maintenance_lease()?;
    assert_eq!(persisted.owner_id(), Some(owner));
    assert_eq!(persisted.epoch().get(), 1);
    assert_eq!(persisted.revision().get(), 2);
    drop(reopened);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn recovery_lease_live_read_only_preserves_row_and_path_identities()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("recovery-live-read-only")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xE160), location_id(0xE161), 1)?;
    let store = WorkspaceStore::open(&layout, &workspace_command)?;
    let expected = store.get_recovery_maintenance_lease()?;
    drop(store);

    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let database = existing.database_path();
    let wal = super::sidecar_path(&database, "-wal");
    let shm = super::sidecar_path(&database, "-shm");
    let before = (
        super::inspect_regular_file(&database, true)?,
        super::inspect_regular_file(&wal, true)?,
        super::inspect_regular_file(&shm, true)?,
    );

    let observed = WorkspaceStore::inspect_recovery_maintenance_lease_live_read_only(&existing)?;
    assert_eq!(observed, expected);
    assert_eq!(
        (
            super::inspect_regular_file(&database, true)?,
            super::inspect_regular_file(&wal, true)?,
            super::inspect_regular_file(&shm, true)?,
        ),
        before
    );

    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn independent_recovery_handles_have_one_winner_and_no_double_epoch()
-> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root("recovery-race")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xE110), location_id(0xE111), 1)?;
    drop(WorkspaceStore::open(&layout, &workspace_command)?);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let first_store = WorkspaceStore::open_existing(&existing)?;
    let second_store = WorkspaceStore::open_existing(&existing)?;
    let first_command = ClaimRecoveryLease::new(
        workspace_command.id(),
        runtime_id(0xE112),
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(1)?,
    )?;
    let second_command = ClaimRecoveryLease::new(
        workspace_command.id(),
        runtime_id(0xE113),
        RecoveryLeaseDurationMillis::new(1_000)?,
        timestamp(1)?,
    )?;

    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            let mut store = first_store;
            store.claim_recovery_maintenance_lease(first_command)
        });
        let second = scope.spawn(move || {
            let mut store = second_store;
            store.claim_recovery_maintenance_lease(second_command)
        });
        (
            first
                .join()
                .map_err(|_| std::io::Error::other("first recovery claim thread must not panic")),
            second
                .join()
                .map_err(|_| std::io::Error::other("second recovery claim thread must not panic")),
        )
    });
    let first = first??;
    let second = second??;
    let statuses = [first.status(), second.status()];
    assert!(statuses.contains(&RecoveryLeaseClaimStatus::Acquired));
    assert!(statuses.contains(&RecoveryLeaseClaimStatus::Busy));
    let winner = if first.status() == RecoveryLeaseClaimStatus::Acquired {
        first.lease()
    } else {
        second.lease()
    };
    assert_eq!(winner.epoch().get(), 1);
    assert_eq!(winner.revision().get(), 2);

    let final_store = WorkspaceStore::open_existing(&existing)?;
    let persisted = final_store.get_recovery_maintenance_lease()?;
    assert_eq!(persisted.epoch().get(), 1);
    assert_eq!(persisted.revision().get(), 2);
    assert_eq!(persisted.owner_id(), winner.owner_id());
    fs::remove_dir_all(root)?;
    Ok(())
}

fn assert_recovery_writer_lock_held(
    connection: &mut Connection,
) -> Result<(), WorkspaceStoreError> {
    match connection.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(probe) => {
            probe.rollback()?;
            Err(WorkspaceStoreError::RecoveryLeaseClockObservation {
                source: Box::new(std::io::Error::other("clock ran before the writer lock")),
            })
        }
        Err(rusqlite::Error::SqliteFailure(error, _))
            if error.code == rusqlite::ErrorCode::DatabaseBusy =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

#[test]
fn recovery_clock_is_sampled_after_lock_and_preserves_requested_duration()
-> Result<(), Box<dyn std::error::Error>> {
    fn clock_test_error(message: &'static str) -> WorkspaceStoreError {
        WorkspaceStoreError::RecoveryLeaseClockObservation {
            source: Box::new(std::io::Error::other(message)),
        }
    }

    let root = unique_root("recovery-clock-after-lock")?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let workspace_command = command(&layout, workspace_id(0xE170), location_id(0xE171), 1)?;
    drop(WorkspaceStore::open(&layout, &workspace_command)?);
    let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
    let first_store = WorkspaceStore::open_existing(&existing)?;
    let second_store = WorkspaceStore::open_existing(&existing)?;
    let workspace_id = workspace_command.id();
    let duration = RecoveryLeaseDurationMillis::new(1_000)?;
    let owner_a = runtime_id(0xE172);
    let owner_b = runtime_id(0xE173);
    let mut lock_probe = Connection::open(existing.database_path())?;
    lock_probe.busy_timeout(Duration::ZERO)?;

    let (first_clock_tx, first_clock_rx) = mpsc::channel();
    let (release_first_tx, release_first_rx) = mpsc::channel();
    let first = thread::spawn(move || {
        let mut store = first_store;
        store.claim_recovery_maintenance_lease_with_clock(workspace_id, owner_a, duration, || {
            assert_recovery_writer_lock_held(&mut lock_probe)?;
            first_clock_tx
                .send(())
                .map_err(|_| clock_test_error("first clock observer was dropped"))?;
            release_first_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| clock_test_error("first clock release was dropped"))?;
            TimestampMillis::new(2).map_err(|source| {
                WorkspaceStoreError::RecoveryLeaseClockObservation {
                    source: Box::new(source),
                }
            })
        })
    });
    first_clock_rx.recv_timeout(Duration::from_secs(5))?;

    let (second_started_tx, second_started_rx) = mpsc::channel();
    let (second_clock_tx, second_clock_rx) = mpsc::channel();
    let second = thread::spawn(move || {
        second_started_tx
            .send(())
            .map_err(|_| clock_test_error("second claim was not admitted"))?;
        let mut store = second_store;
        store.claim_recovery_maintenance_lease_with_clock(workspace_id, owner_b, duration, || {
            second_clock_tx
                .send(())
                .map_err(|_| clock_test_error("second clock observer was dropped"))?;
            TimestampMillis::new(3).map_err(|source| {
                WorkspaceStoreError::RecoveryLeaseClockObservation {
                    source: Box::new(source),
                }
            })
        })
    });
    second_started_rx.recv_timeout(Duration::from_secs(5))?;
    assert!(matches!(
        second_clock_rx.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    release_first_tx.send(())?;

    let first = first
        .join()
        .map_err(|_| std::io::Error::other("first recovery clock thread panicked"))??;
    second_clock_rx.recv_timeout(Duration::from_secs(5))?;
    let second = second
        .join()
        .map_err(|_| std::io::Error::other("second recovery clock thread panicked"))??;

    assert_eq!(first.status(), RecoveryLeaseClaimStatus::Acquired);
    assert_eq!(first.lease().owner_id(), Some(owner_a));
    assert_eq!(first.lease().updated_at(), timestamp(2)?);
    assert_eq!(first.lease().lease_until(), Some(timestamp(1_002)?));
    assert_eq!(first.lease().revision().get(), 2);
    assert_eq!(second.status(), RecoveryLeaseClaimStatus::Busy);
    assert_eq!(second.lease(), first.lease());

    // A caller timestamp captured at t1 and applied after the t2 commit is
    // still rejected by the explicit native command path.
    let stale = ClaimRecoveryLease::new(workspace_id, owner_b, duration, timestamp(1)?)?;
    let mut explicit_store = WorkspaceStore::open_existing(&existing)?;
    assert!(matches!(
        explicit_store.claim_recovery_maintenance_lease(stale),
        Err(WorkspaceStoreError::Recovery(
            RecoveryStoreError::Transition(RecoveryLeaseTransitionError::TimestampInversion)
        ))
    ));
    assert_eq!(
        explicit_store.get_recovery_maintenance_lease()?,
        first.lease().clone()
    );

    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn activity_successor_is_terminal_cas_idempotent_and_readback_fenced()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, _layout, mut store, predecessor_id) = store_with_activity("activity-successor")?;
    let workspace_id = store.workspace()?.id();
    let predecessor = store
        .get_activity(predecessor_id)?
        .ok_or("predecessor missing")?;
    let predecessor = store.set_activity_state(&forge_domain::SetActivityState::new(
        predecessor.id(),
        predecessor.revision(),
        ActivityState::Closed,
        timestamp(3)?,
    ))?;
    let successor_id = activity_id(0xF001);
    let command = forge_domain::CreateActivitySuccessor::new(
        workspace_id,
        WorkspaceRevision::INITIAL,
        predecessor.id(),
        predecessor.revision(),
        successor_id,
        AgentSessionId::from_uuid(Uuid::from_u128(0xF002)),
        RuntimeInstanceId::from_uuid(Uuid::from_u128(0xF003)),
        timestamp(4)?,
    )?;

    let created = store.create_activity_successor(&command)?;
    assert!(created.created());
    assert_eq!(
        created.relation().predecessor_activity_id(),
        predecessor.id()
    );
    assert_eq!(created.successor().id(), successor_id);
    assert!(created.successor().lease().is_unleased());

    let replay_command = forge_domain::CreateActivitySuccessor::new(
        workspace_id,
        WorkspaceRevision::INITIAL,
        predecessor.id(),
        predecessor.revision(),
        successor_id,
        AgentSessionId::from_uuid(Uuid::from_u128(0xF007)),
        RuntimeInstanceId::from_uuid(Uuid::from_u128(0xF008)),
        timestamp(1)?,
    )?;
    let replayed = store.create_activity_successor(&replay_command)?;
    assert!(!replayed.created());
    assert_eq!(replayed.relation(), created.relation());
    assert_eq!(replayed.successor(), created.successor());

    let readback = store
        .get_activity_successor(predecessor.id())?
        .ok_or("successor readback missing")?;
    assert_eq!(readback.0, created.relation());
    assert_eq!(readback.1, *created.successor());

    let conflict = forge_domain::CreateActivitySuccessor::new(
        workspace_id,
        WorkspaceRevision::INITIAL,
        predecessor.id(),
        predecessor.revision(),
        activity_id(0xF004),
        AgentSessionId::from_uuid(Uuid::from_u128(0xF005)),
        RuntimeInstanceId::from_uuid(Uuid::from_u128(0xF006)),
        timestamp(5)?,
    )?;
    assert!(matches!(
        store.create_activity_successor(&conflict),
        Err(WorkspaceStoreError::ActivitySuccessorConflict { .. })
    ));

    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn activity_successor_rolls_back_when_target_already_exists_or_predecessor_is_open()
-> Result<(), Box<dyn std::error::Error>> {
    let (root, _layout, mut store, predecessor_id) =
        store_with_activity("activity-successor-rollback")?;
    let workspace_id = store.workspace()?.id();
    let predecessor = store
        .get_activity(predecessor_id)?
        .ok_or("predecessor missing")?;
    let open_command = forge_domain::CreateActivitySuccessor::new(
        workspace_id,
        WorkspaceRevision::INITIAL,
        predecessor.id(),
        predecessor.revision(),
        activity_id(0xF101),
        AgentSessionId::from_uuid(Uuid::from_u128(0xF102)),
        RuntimeInstanceId::from_uuid(Uuid::from_u128(0xF103)),
        timestamp(2)?,
    )?;
    assert!(matches!(
        store.create_activity_successor(&open_command),
        Err(WorkspaceStoreError::ActivitySuccessorPredecessorNotTerminal { .. })
    ));
    assert_eq!(store.list_activities(ActivityListLimit::DEFAULT)?.len(), 1);

    let predecessor = store.set_activity_state(&forge_domain::SetActivityState::new(
        predecessor.id(),
        predecessor.revision(),
        ActivityState::Closed,
        timestamp(3)?,
    ))?;
    store.create_activity(&CreateActivity::new(
        activity_id(0xF104),
        workspace_id,
        WorkspaceRevision::INITIAL,
        timestamp(4)?,
    ))?;
    let target_exists = forge_domain::CreateActivitySuccessor::new(
        workspace_id,
        WorkspaceRevision::INITIAL,
        predecessor.id(),
        predecessor.revision(),
        activity_id(0xF104),
        AgentSessionId::from_uuid(Uuid::from_u128(0xF105)),
        RuntimeInstanceId::from_uuid(Uuid::from_u128(0xF106)),
        timestamp(5)?,
    )?;
    assert!(matches!(
        store.create_activity_successor(&target_exists),
        Err(WorkspaceStoreError::ActivitySuccessorTargetAlreadyExists(id)) if id == activity_id(0xF104)
    ));
    assert!(store.get_activity_successor(predecessor.id())?.is_none());
    assert_eq!(store.list_activities(ActivityListLimit::DEFAULT)?.len(), 2);

    fs::remove_dir_all(root)?;
    Ok(())
}

fn inventory_seeded_agent(
    store: &WorkspaceStore,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    seed: u128,
) -> Result<forge_domain::RegisteredAgentInstance, Box<dyn std::error::Error>> {
    let agent = migration_test_agent(workspace_id, activity_id, seed)?;
    crate::legacy_agent_seed::seed_agent(
        &store.connection,
        &agent,
        Some(forge_domain::AgentEventId::from_uuid(Uuid::from_u128(
            seed + 2,
        ))),
    )?;
    Ok(agent)
}
