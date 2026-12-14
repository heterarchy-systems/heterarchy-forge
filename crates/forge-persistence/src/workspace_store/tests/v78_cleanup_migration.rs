use std::fs;
use std::path::Path;

use forge_domain::{
    ActivityId, AgentAssignmentId, AgentInstanceId, AgentInstanceRevision, AgentSessionId,
    ChangeSetId, CreateActivity, DagNodeId, DagRevisionNumber, DagRunId, DiffId,
    EstablishWorkspace, ExecutionId, ExecutionRevision, ExecutionState, GoalEvidenceRef, GoalId,
    GoalRevision, TimestampMillis, WorkCreditBudget, WorkspaceRevision, WorkspaceRoot,
};
use rusqlite::{Connection, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{
    CURRENT_SCHEMA_VERSION, WorkspaceStore, WorkspaceStoreError, downgrade_root_binding_to_legacy,
    location_id, unique_root, workspace_id,
};
use crate::AgentOperationsFreezeRequest;
use crate::dag_run_settled::{
    DAG_RUN_SETTLED_KIND, DagRunSettledEffectFact, DagRunSettledEffectFactParts,
    enqueue_dag_run_settled,
};
use crate::workspace_effect_fact_outbox::{
    ASSIGNMENT_OFFERED_KIND, ASSIGNMENT_REVIEWED_KIND, ASSIGNMENT_SUBMITTED_KIND,
    AssignmentReviewedOutcome, DAG_SETTLED_KIND, DagSettledEffectFact, DagSettledEffectFactParts,
    EXECUTION_TERMINAL_KIND, EffectFact, EffectFactOutboxError, append_dag_settled,
};
use crate::workspace_store::DROPPED_V78_TABLES;
use forge_workspace::WorkspaceStateLayout;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type SqliteBytesSnapshot = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

const EXPECTED_V79_TABLE_COUNT: i64 = 85;

fn ts(value: i64) -> TestResult<TimestampMillis> {
    Ok(TimestampMillis::new(value)?)
}

fn id(value: u128) -> Uuid {
    Uuid::from_u128(value)
}

fn count_user_tables(connection: &Connection) -> TestResult<i64> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        [],
        |row| row.get(0),
    )?;
    Ok(count)
}

fn sqlite_bytes_snapshot(db_path: &Path) -> TestResult<SqliteBytesSnapshot> {
    let main = fs::read(db_path)?;
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = std::path::PathBuf::from(wal_os);
    let mut shm_os = db_path.as_os_str().to_os_string();
    shm_os.push("-shm");
    let shm_path = std::path::PathBuf::from(shm_os);
    let wal = wal_path.exists().then(|| fs::read(&wal_path)).transpose()?;
    let shm = shm_path.exists().then(|| fs::read(&shm_path)).transpose()?;
    Ok((main, wal, shm))
}

fn assert_no_fk_violations(connection: &Connection) -> TestResult {
    let mut stmt = connection.prepare("PRAGMA foreign_key_check")?;
    let mut rows = stmt.query([])?;
    assert!(
        rows.next()?.is_none(),
        "PRAGMA foreign_key_check reported violations after v78 migration"
    );
    Ok(())
}

fn assert_all_dropped_tables_absent(connection: &Connection) -> TestResult {
    for table in DROPPED_V78_TABLES {
        let exists: i64 = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
            params![table],
            |row| row.get(0),
        )?;
        assert_eq!(exists, 0, "dropped v78 table still present: {table}");
    }
    Ok(())
}

fn create_delegated_v78_workspace(
    label: &str,
    ws_seed: u128,
) -> TestResult<(
    std::path::PathBuf,
    WorkspaceStateLayout,
    Uuid,
    Uuid,
    forge_domain::WorkspaceId,
    ActivityId,
)> {
    let root = unique_root(label)?;
    let layout = WorkspaceStateLayout::initialize(&root)?;
    let ws_id = workspace_id(ws_seed);
    let loc_id = location_id(ws_seed + 1);
    let establish = EstablishWorkspace::new(
        ws_id,
        loc_id,
        WorkspaceRoot::from_canonical(layout.workspace_root().to_path_buf())?,
        layout.root_fingerprint()?,
        ts(100)?,
    );
    let mut store = WorkspaceStore::open(&layout, &establish)?;
    let act_id = ActivityId::from_uuid(id(ws_seed + 2));
    let _activity = store.create_activity(&CreateActivity::new(
        act_id,
        ws_id,
        WorkspaceRevision::INITIAL,
        ts(110)?,
    ))?;
    let migration_id = id(ws_seed + 3);
    let destination_id = id(ws_seed + 4);
    let freeze = store.freeze_agent_operations(&AgentOperationsFreezeRequest::new(
        migration_id,
        destination_id,
        ts(120)?,
    )?)?;
    let _delegation = store.delegate_agent_operations(&freeze, [0x44; 32], ts(130)?)?;
    drop(store);
    Ok((root, layout, migration_id, destination_id, ws_id, act_id))
}

fn create_legacy_outbox_tables(connection: &Connection) -> TestResult {
    connection.execute_batch(
        "DROP INDEX IF EXISTS effect_fact_outbox_workspace_sequence_idx;
         DROP TABLE IF EXISTS effect_fact_outbox_entries;
         CREATE TABLE effect_fact_outbox_entries (
             sequence INTEGER PRIMARY KEY AUTOINCREMENT,
             migration_id BLOB NOT NULL,
             destination_id BLOB NOT NULL,
             workspace_id BLOB NOT NULL,
             fact_kind INTEGER NOT NULL
         );
         CREATE TABLE effect_fact_outbox_execution_terminal (
             outbox_sequence INTEGER PRIMARY KEY,
             execution_id BLOB NOT NULL,
             activity_id BLOB NOT NULL,
             execution_revision INTEGER NOT NULL,
             execution_state INTEGER NOT NULL,
             observed_at_ms INTEGER NOT NULL,
             agent_id BLOB NOT NULL,
             agent_revision INTEGER NOT NULL,
             session_id BLOB,
             goal_id BLOB NOT NULL,
             goal_revision INTEGER NOT NULL,
             dag_revision INTEGER NOT NULL,
             node_id BLOB NOT NULL,
             node_revision INTEGER NOT NULL,
             verification_input_id BLOB,
             verification_input_fingerprint BLOB,
             verification_disposition INTEGER,
             verification_output_integrity INTEGER,
             verification_output_fingerprint BLOB
         );
         CREATE TABLE effect_fact_outbox_assignment_offered (
             outbox_sequence INTEGER PRIMARY KEY,
             assignment_id BLOB NOT NULL,
             workspace_id BLOB NOT NULL,
             activity_id BLOB NOT NULL,
             goal_id BLOB NOT NULL,
             node_id BLOB NOT NULL,
             target_agent_id BLOB NOT NULL,
             target_session_id BLOB,
             credit_budget INTEGER,
             offered_at_ms INTEGER NOT NULL
         );
         CREATE TABLE effect_fact_outbox_assignment_review (
             outbox_sequence INTEGER PRIMARY KEY,
             assignment_id BLOB NOT NULL,
             workspace_id BLOB NOT NULL,
             activity_id BLOB NOT NULL,
             goal_id BLOB NOT NULL,
             node_id BLOB NOT NULL,
             target_agent_id BLOB NOT NULL,
             target_session_id BLOB,
             outcome TEXT NOT NULL,
             credit_budget INTEGER,
             reviewer_agent_id BLOB NOT NULL,
             reviewer_session_id BLOB,
             result_digest BLOB,
             observed_at_ms INTEGER NOT NULL
         );
         CREATE TABLE effect_fact_outbox_assignment_submitted (
             outbox_sequence INTEGER PRIMARY KEY,
             assignment_id BLOB NOT NULL,
             workspace_id BLOB NOT NULL,
             activity_id BLOB NOT NULL,
             goal_id BLOB NOT NULL,
             node_id BLOB NOT NULL,
             target_agent_id BLOB NOT NULL,
             target_session_id BLOB,
             source_count INTEGER NOT NULL,
             source_digests BLOB,
             source_kinds BLOB,
             result_digest BLOB,
             submitted_at_ms INTEGER NOT NULL,
             source_refs_recorded INTEGER NOT NULL,
             migration_id BLOB NOT NULL,
             destination_id BLOB NOT NULL
         );
         CREATE TABLE effect_fact_outbox_assignment_submitted_source_ref (
             outbox_sequence INTEGER NOT NULL,
             ordinal INTEGER NOT NULL,
             evidence_kind INTEGER NOT NULL,
             evidence_id BLOB NOT NULL,
             PRIMARY KEY (outbox_sequence, ordinal)
         );",
    )?;
    Ok(())
}

fn encode_legacy_dag_settled_sidecar(
    sequence: i64,
    migration_id: Uuid,
    destination_id: Uuid,
    fact: &DagSettledEffectFact,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(209);
    body.extend_from_slice(b"FGDSFCT1");
    body.extend_from_slice(&sequence.to_be_bytes());
    body.extend_from_slice(migration_id.as_bytes());
    body.extend_from_slice(destination_id.as_bytes());
    body.extend_from_slice(fact.workspace_id().into_uuid().as_bytes());
    body.extend_from_slice(fact.settlement_id().as_bytes());
    body.extend_from_slice(fact.activity_id().into_uuid().as_bytes());
    body.extend_from_slice(fact.goal_id().into_uuid().as_bytes());
    body.extend_from_slice(&fact.goal_revision().get().to_be_bytes());
    body.extend_from_slice(&fact.dag_revision().get().to_be_bytes());
    body.extend_from_slice(&fact.settled_file_count().to_be_bytes());
    body.extend_from_slice(&fact.settled_tree_digest());
    body.extend_from_slice(fact.coordinator_agent_id().into_uuid().as_bytes());
    if let Some(session) = fact.coordinator_session_id() {
        body.push(1);
        body.extend_from_slice(session.into_uuid().as_bytes());
    } else {
        body.push(0);
        body.extend_from_slice(&[0_u8; 16]);
    }
    body.extend_from_slice(&fact.settled_at().get().to_be_bytes());
    let digest: [u8; 32] = Sha256::digest(&body).into();
    body.extend_from_slice(&digest);
    body
}

fn encode_legacy_dag_run_settled_sidecar(
    sequence: i64,
    migration_id: Uuid,
    destination_id: Uuid,
    fact: &DagRunSettledEffectFact,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(226);
    body.extend_from_slice(b"FGDRFCT1");
    body.extend_from_slice(&sequence.to_be_bytes());
    body.extend_from_slice(migration_id.as_bytes());
    body.extend_from_slice(destination_id.as_bytes());
    body.extend_from_slice(fact.workspace_id().into_uuid().as_bytes());
    body.extend_from_slice(fact.settlement_id().as_bytes());
    if let Some(activity) = fact.activity_id() {
        body.push(1);
        body.extend_from_slice(activity.into_uuid().as_bytes());
    } else {
        body.push(0);
        body.extend_from_slice(&[0_u8; 16]);
    }
    body.extend_from_slice(fact.dag_run_id().into_uuid().as_bytes());
    body.extend_from_slice(&fact.settled_file_count().to_be_bytes());
    body.extend_from_slice(&fact.settled_tree_digest());
    body.extend_from_slice(&fact.converged_diff_digest());
    body.extend_from_slice(fact.coordinator_agent_id().into_uuid().as_bytes());
    if let Some(session) = fact.coordinator_session_id() {
        body.push(1);
        body.extend_from_slice(session.into_uuid().as_bytes());
    } else {
        body.push(0);
        body.extend_from_slice(&[0_u8; 16]);
    }
    body.extend_from_slice(&fact.settled_at().get().to_be_bytes());
    let digest: [u8; 32] = Sha256::digest(&body).into();
    body.extend_from_slice(&digest);
    body
}

fn install_legacy_diff_and_dead_tables(
    connection: &Connection,
    ws_id: forge_domain::WorkspaceId,
    act_id: ActivityId,
    diff_id: DiffId,
    change_set_id: ChangeSetId,
    mutation_id: Uuid,
) -> TestResult {
    connection.execute_batch(
        "CREATE TABLE change_sets (changeset_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE file_mutations (mutation_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE tree_mutations (tree_mutation_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE source_tree_requests (request_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE checkpoints (checkpoint_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE checkpoint_restores (restore_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE agent_effect_outbox_entries (sequence INTEGER PRIMARY KEY);
         CREATE TABLE agent_effect_outbox_focus (sequence INTEGER PRIMARY KEY);
         CREATE TABLE agent_effect_outbox_transitions (sequence INTEGER PRIMARY KEY);
         CREATE TABLE agent_effect_outbox_recipients (sequence INTEGER PRIMARY KEY);
         CREATE TABLE leadership_work_cuts (cut_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE workspace_execution_stops (stop_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE expired_activity_recovery_receipts (request_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE home_transfer_reservation_retirements (reservation_request_id BLOB PRIMARY KEY NOT NULL);
         CREATE TABLE agent_session_reconciliations (request_id BLOB PRIMARY KEY NOT NULL);
         DROP TABLE IF EXISTS diff_evidence;
         CREATE TABLE diff_evidence (
             diff_id BLOB PRIMARY KEY NOT NULL CHECK(length(diff_id) = 16),
             changeset_id BLOB NOT NULL UNIQUE REFERENCES change_sets(changeset_id) CHECK(length(changeset_id) = 16),
             workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16),
             activity_id BLOB NOT NULL REFERENCES activities(activity_id) CHECK(length(activity_id) = 16),
             origin_kind INTEGER NOT NULL CHECK(origin_kind IN (0, 1)),
             mutation_id BLOB REFERENCES file_mutations(mutation_id) CHECK(mutation_id IS NULL OR length(mutation_id) = 16),
             state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 5),
             render_kind INTEGER NOT NULL CHECK(render_kind BETWEEN 0 AND 3),
             pending_relative_path BLOB,
             artifact_relative_path BLOB,
             compressed_hash BLOB,
             uncompressed_hash BLOB,
             compressed_size INTEGER,
             uncompressed_size INTEGER,
             renderer_version INTEGER NOT NULL CHECK(renderer_version >= 1),
             redaction_policy_version INTEGER NOT NULL CHECK(redaction_policy_version >= 1),
             created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
             updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0),
             revision INTEGER NOT NULL CHECK(revision >= 1)
         );",
    )?;
    connection.execute(
        "INSERT INTO change_sets(changeset_id) VALUES(?1)",
        params![change_set_id.into_uuid().as_bytes()],
    )?;
    connection.execute(
        "INSERT INTO file_mutations(mutation_id) VALUES(?1)",
        params![mutation_id.as_bytes()],
    )?;
    connection.execute(
        "INSERT INTO diff_evidence (
            diff_id, changeset_id, workspace_id, activity_id, origin_kind, mutation_id,
            state, render_kind, pending_relative_path, artifact_relative_path,
            compressed_hash, uncompressed_hash, compressed_size, uncompressed_size,
            renderer_version, redaction_policy_version, created_at_ms, updated_at_ms, revision
         ) VALUES (
            ?1, ?2, ?3, ?4, 0, ?5,
            2, 2, NULL, NULL,
            NULL, NULL, NULL, NULL,
            1, 1, 200, 200, 2
         )",
        params![
            diff_id.into_uuid().as_bytes(),
            change_set_id.into_uuid().as_bytes(),
            ws_id.into_uuid().as_bytes(),
            act_id.into_uuid().as_bytes(),
            mutation_id.as_bytes(),
        ],
    )?;
    connection.execute(
        "INSERT INTO diff_entries (
            diff_id, ordinal, subject_kind, primary_path, secondary_path,
            kind, additions, deletions
         ) VALUES (?1, 0, 0, ?2, NULL, 1, 3, 1)",
        params![diff_id.into_uuid().as_bytes(), b"src/lib.rs".as_slice()],
    )?;
    Ok(())
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Single end-to-end v56 read-only inspection and v78 migration proof."
)]
fn v56_read_only_inspection_succeeds_without_mutation_and_rw_open_migrates_to_v78() -> TestResult {
    let (root, layout, migration_id, destination_id, ws_id, act_id) =
        create_delegated_v78_workspace("v56-ro-and-migrate", 0x5600)?;

    let exec_id = ExecutionId::from_uuid(id(0x5610));
    let agent_id = AgentInstanceId::from_uuid(id(0x5611));
    let session_id = AgentSessionId::from_uuid(id(0x5612));
    let goal_id = GoalId::from_uuid(id(0x5613));
    let node_id = DagNodeId::from_uuid(id(0x5614));
    let change_set_id = ChangeSetId::from_uuid(id(0x5616));
    let diff_id = DiffId::for_change_set(change_set_id);
    let mutation_id = id(0x5617);

    // Downgrade the workspace DB to a realistic v56 layout: legacy outbox tables,
    // legacy diff_evidence FKs to change_sets/file_mutations, dead tables, and
    // user_version = 56.
    {
        let connection = Connection::open(layout.database_path())?;
        connection.pragma_update(None, "foreign_keys", false)?;
        // Strip v59+ tables so the database matches an authentic v56 workspace DB
        // and verify migrate_legacy_to_v78 recreates them cleanly.
        crate::evaluation_schema_fixture::remove_empty_evaluation_schema(&connection)?;
        connection.execute_batch(
            "DROP TRIGGER IF EXISTS agent_binding_activations_block_rejection;
             DROP TABLE IF EXISTS execution_native_closures;
             DROP TABLE IF EXISTS recovery_run_executions;
             DROP TABLE IF EXISTS recovery_run_activities;
             DROP TABLE IF EXISTS recovery_runs;
             DROP TABLE IF EXISTS agent_binding_rejections;
             DROP TABLE IF EXISTS home_transfer_source_activities;
             DROP TABLE IF EXISTS home_transfer_source_agents;
             DROP TABLE IF EXISTS home_transfer_source_sessions;
             DROP TABLE IF EXISTS home_transfer_source_subjects;
             DROP TABLE IF EXISTS home_transfer_source_operations;
             DROP TABLE IF EXISTS dag_node_completion_receipts;
             DROP TABLE IF EXISTS goal_dag_node_verification_declarations;
             DROP TABLE IF EXISTS dag_node_candidates;
             DROP TABLE IF EXISTS agent_assignment_offer_seals;",
        )?;
        install_legacy_diff_and_dead_tables(
            &connection,
            ws_id,
            act_id,
            diff_id,
            change_set_id,
            mutation_id,
        )?;
        create_legacy_outbox_tables(&connection)?;
        connection.execute(
            "INSERT INTO effect_fact_outbox_entries(sequence, migration_id, destination_id, workspace_id, fact_kind)
             VALUES(1, ?1, ?2, ?3, ?4)",
            params![
                migration_id.as_bytes(),
                destination_id.as_bytes(),
                ws_id.into_uuid().as_bytes(),
                EXECUTION_TERMINAL_KIND,
            ],
        )?;
        connection.execute(
            "INSERT INTO effect_fact_outbox_execution_terminal(
                outbox_sequence, execution_id, activity_id, execution_revision, execution_state,
                observed_at_ms, agent_id, agent_revision, session_id, goal_id, goal_revision,
                dag_revision, node_id, node_revision
             ) VALUES (1, ?1, ?2, 3, 2, 500, ?3, 2, ?4, ?5, 1, 1, ?6, 2)",
            params![
                exec_id.into_uuid().as_bytes(),
                act_id.into_uuid().as_bytes(),
                agent_id.into_uuid().as_bytes(),
                session_id.into_uuid().as_bytes(),
                goal_id.into_uuid().as_bytes(),
                node_id.into_uuid().as_bytes(),
            ],
        )?;
        downgrade_root_binding_to_legacy(&connection, &layout)?;
        connection.pragma_update(None, "user_version", 56_i64)?;
        connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    }

    let existing = WorkspaceStateLayout::inspect_existing(&root)?
        .ok_or("existing v56 workspace layout missing")?;
    let before_bytes = sqlite_bytes_snapshot(&existing.database_path())?;

    // All four read-only inspection paths must succeed on v56 without triggering
    // WorkspaceSchemaOutdated or mutating a single byte on disk.
    let live = WorkspaceStore::inspect_existing_identity_live_read_only(&existing)?;
    assert_eq!(live.id(), ws_id);
    let identity = WorkspaceStore::inspect_existing_identity_read_only(&existing)?;
    assert_eq!(identity.id(), ws_id);
    let inspection = WorkspaceStore::inspect_existing_read_only(&existing)?;
    assert_eq!(inspection.id(), ws_id);
    let doctor = WorkspaceStore::doctor_existing_read_only(&existing)?;
    assert_eq!(doctor.workspace_id(), ws_id);
    assert_eq!(doctor.schema_version(), 56);

    let after_ro_bytes = sqlite_bytes_snapshot(&existing.database_path())?;
    assert_eq!(
        before_bytes, after_ro_bytes,
        "read-only v56 inspection mutated SQLite bytes on disk"
    );

    // Opening RW migrates v56 cleanly to v79 with exact 85 tables and intact data.
    let store = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(store.health()?.schema_version(), CURRENT_SCHEMA_VERSION);
    assert_eq!(store.workspace()?.id(), ws_id);
    assert!(store.get_activity(act_id)?.is_some());

    let diff = store
        .get_diff(diff_id)?
        .ok_or("v56 diff_evidence row lost across v78 migration")?;
    assert_eq!(diff.change_set_id(), change_set_id);

    let facts = store.effect_fact_outbox(0, 64)?;
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].sequence(), 1);
    match facts[0].fact() {
        EffectFact::ExecutionTerminal(fact) => {
            assert_eq!(fact.execution_id(), exec_id);
            assert_eq!(fact.activity_id(), act_id);
            assert_eq!(fact.execution_revision(), ExecutionRevision::new(3)?);
            assert_eq!(fact.state(), ExecutionState::Completed);
            assert_eq!(fact.agent_id(), agent_id);
            assert_eq!(fact.agent_revision(), AgentInstanceRevision::new(2)?);
            assert_eq!(fact.session_id(), Some(session_id));
            assert_eq!(fact.goal_id(), goal_id);
            assert_eq!(fact.node_id(), node_id);
        }
        other => return Err(format!("expected ExecutionTerminal, got {other:?}").into()),
    }
    drop(store);

    let verify = Connection::open(existing.database_path())?;
    assert_eq!(count_user_tables(&verify)?, EXPECTED_V79_TABLE_COUNT);
    assert_all_dropped_tables_absent(&verify)?;
    assert_no_fk_violations(&verify)?;

    // Also verify fresh v79 DB has the exact same table count (85).
    let (fresh_root, fresh_layout, _, _, _, _) =
        create_delegated_v78_workspace("v78-fresh-parity", 0x5690)?;
    let fresh_conn = Connection::open(fresh_layout.database_path())?;
    assert_eq!(count_user_tables(&fresh_conn)?, EXPECTED_V79_TABLE_COUNT);
    drop(fresh_conn);
    fs::remove_dir_all(&fresh_root)?;

    fs::remove_dir_all(&root)?;
    Ok(())
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Single end-to-end v77 -> v78 upgrade proof covering all 6 outbox kinds, sidecars, FKs, and triggers."
)]
fn v77_migration_consolidates_all_effect_fact_kinds_and_sidecars_and_rebuilds_fks_and_triggers()
-> TestResult {
    let (root, layout, migration_id, destination_id, ws_id, act_id) =
        create_delegated_v78_workspace("v77-full-migrate", 0x7700)?;

    let exec_id = ExecutionId::from_uuid(id(0x7710));
    let agent_id = AgentInstanceId::from_uuid(id(0x7711));
    let reviewer_id = AgentInstanceId::from_uuid(id(0x7712));
    let session_id = AgentSessionId::from_uuid(id(0x7713));
    let goal_id = GoalId::from_uuid(id(0x7714));
    let node_id = DagNodeId::from_uuid(id(0x7715));
    let offered_assignment_id = AgentAssignmentId::from_uuid(id(0x7716));
    let reviewed_assignment_id = AgentAssignmentId::from_uuid(id(0x7717));
    let submitted_assignment_id = AgentAssignmentId::from_uuid(id(0x7718));
    let source_exec_id = ExecutionId::from_uuid(id(0x7719));
    let change_set_id = ChangeSetId::from_uuid(id(0x771B));
    let diff_id = DiffId::for_change_set(change_set_id);
    let mutation_id = id(0x771C);

    let dag_fact = DagSettledEffectFact::from_parts(DagSettledEffectFactParts {
        settlement_id: id(0x7720),
        workspace_id: ws_id,
        activity_id: act_id,
        goal_id,
        goal_revision: GoalRevision::new(2)?,
        dag_revision: DagRevisionNumber::new(1)?,
        settled_file_count: 4,
        settled_tree_digest: [0xAB; 32],
        coordinator_agent_id: agent_id,
        coordinator_session_id: Some(session_id),
        settled_at: ts(900)?,
    })?;
    let dag_run_fact = DagRunSettledEffectFact::from_parts(DagRunSettledEffectFactParts {
        settlement_id: id(0x7721),
        workspace_id: ws_id,
        activity_id: Some(act_id),
        dag_run_id: DagRunId::from_uuid(id(0x7722)),
        settled_file_count: 7,
        settled_tree_digest: [0xBC; 32],
        converged_diff_digest: [0xCD; 32],
        coordinator_agent_id: agent_id,
        coordinator_session_id: None,
        settled_at: ts(950)?,
    })?;

    // Downgrade DB to authentic v77 state: legacy agent_assignments with home_handoff FK
    // + origin trigger, legacy diff_evidence FKs, legacy home_reservation_retirement triggers,
    // legacy multi-table effect_fact_outbox_* rows, and legacy .fact sidecars on disk.
    {
        let connection = Connection::open(layout.database_path())?;
        connection.pragma_update(None, "foreign_keys", false)?;
        install_legacy_diff_and_dead_tables(
            &connection,
            ws_id,
            act_id,
            diff_id,
            change_set_id,
            mutation_id,
        )?;
        connection.execute_batch(
            "CREATE TABLE home_handoff_acceptance_outcomes (receipt_id BLOB PRIMARY KEY NOT NULL);
             ALTER TABLE agent_assignments ADD COLUMN origin_kind INTEGER NOT NULL DEFAULT 0 CHECK(origin_kind IN (0, 1));
             ALTER TABLE agent_assignments ADD COLUMN home_receipt_id BLOB REFERENCES home_handoff_acceptance_outcomes(receipt_id);
             CREATE TRIGGER agent_assignments_origin_immutable
             BEFORE UPDATE ON agent_assignments
             WHEN OLD.origin_kind != NEW.origin_kind OR OLD.home_receipt_id IS NOT NEW.home_receipt_id
             BEGIN SELECT RAISE(ABORT, 'immutable'); END;
             CREATE TRIGGER agent_instances_block_home_reservation_retirement
             BEFORE INSERT ON agent_instances
             WHEN EXISTS(SELECT 1 FROM home_transfer_reservation_retirements WHERE reservation_request_id = NEW.agent_id)
             BEGIN SELECT RAISE(ABORT, 'retired'); END;
             CREATE TRIGGER agent_instances_update_block_home_reservation_retirement
             BEFORE UPDATE ON agent_instances
             WHEN EXISTS(SELECT 1 FROM home_transfer_reservation_retirements WHERE reservation_request_id = NEW.agent_id)
             BEGIN SELECT RAISE(ABORT, 'retired'); END;
             CREATE TRIGGER agent_binding_activations_block_home_reservation_retirement
             BEFORE INSERT ON agent_binding_activations
             WHEN EXISTS(SELECT 1 FROM home_transfer_reservation_retirements WHERE reservation_request_id = NEW.request_id)
             BEGIN SELECT RAISE(ABORT, 'retired'); END;
             CREATE TRIGGER agent_binding_rejections_block_home_reservation_retirement
             BEFORE INSERT ON agent_binding_rejections
             WHEN EXISTS(SELECT 1 FROM home_transfer_reservation_retirements WHERE reservation_request_id = NEW.request_id)
             BEGIN SELECT RAISE(ABORT, 'retired'); END;",
        )?;

        create_legacy_outbox_tables(&connection)?;
        for (seq, kind) in [
            (1_i64, EXECUTION_TERMINAL_KIND),
            (2, ASSIGNMENT_OFFERED_KIND),
            (3, ASSIGNMENT_REVIEWED_KIND),
            (4, ASSIGNMENT_SUBMITTED_KIND),
            (5, DAG_SETTLED_KIND),
            (6, DAG_RUN_SETTLED_KIND),
        ] {
            connection.execute(
                "INSERT INTO effect_fact_outbox_entries(sequence, migration_id, destination_id, workspace_id, fact_kind)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    seq,
                    migration_id.as_bytes(),
                    destination_id.as_bytes(),
                    ws_id.into_uuid().as_bytes(),
                    kind,
                ],
            )?;
        }
        connection.execute(
            "INSERT INTO effect_fact_outbox_execution_terminal(
                outbox_sequence, execution_id, activity_id, execution_revision, execution_state,
                observed_at_ms, agent_id, agent_revision, session_id, goal_id, goal_revision,
                dag_revision, node_id, node_revision
             ) VALUES (1, ?1, ?2, 2, 2, 600, ?3, 1, ?4, ?5, 1, 1, ?6, 1)",
            params![
                exec_id.into_uuid().as_bytes(),
                act_id.into_uuid().as_bytes(),
                agent_id.into_uuid().as_bytes(),
                session_id.into_uuid().as_bytes(),
                goal_id.into_uuid().as_bytes(),
                node_id.into_uuid().as_bytes(),
            ],
        )?;
        connection.execute(
            "INSERT INTO effect_fact_outbox_assignment_offered(
                outbox_sequence, assignment_id, workspace_id, activity_id, goal_id, node_id,
                target_agent_id, target_session_id, credit_budget, offered_at_ms
             ) VALUES (2, ?1, ?2, ?3, ?4, ?5, ?6, ?7, 3, 610)",
            params![
                offered_assignment_id.into_uuid().as_bytes(),
                ws_id.into_uuid().as_bytes(),
                act_id.into_uuid().as_bytes(),
                goal_id.into_uuid().as_bytes(),
                node_id.into_uuid().as_bytes(),
                agent_id.into_uuid().as_bytes(),
                session_id.into_uuid().as_bytes(),
            ],
        )?;
        connection.execute(
            "INSERT INTO effect_fact_outbox_assignment_review(
                outbox_sequence, assignment_id, workspace_id, activity_id, goal_id, node_id,
                target_agent_id, target_session_id, outcome, credit_budget, reviewer_agent_id,
                reviewer_session_id, result_digest, observed_at_ms
             ) VALUES (3, ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'Accepted', 5, ?8, NULL, ?9, 620)",
            params![
                reviewed_assignment_id.into_uuid().as_bytes(),
                ws_id.into_uuid().as_bytes(),
                act_id.into_uuid().as_bytes(),
                goal_id.into_uuid().as_bytes(),
                node_id.into_uuid().as_bytes(),
                agent_id.into_uuid().as_bytes(),
                session_id.into_uuid().as_bytes(),
                reviewer_id.into_uuid().as_bytes(),
                [0xEF_u8; 32].as_slice(),
            ],
        )?;
        connection.execute(
            "INSERT INTO effect_fact_outbox_assignment_submitted(
                outbox_sequence, assignment_id, workspace_id, activity_id, goal_id, node_id,
                target_agent_id, target_session_id, source_count, source_digests, source_kinds,
                result_digest, submitted_at_ms, source_refs_recorded, migration_id, destination_id
             ) VALUES (4, ?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9, ?10, 630, 1, ?11, ?12)",
            params![
                submitted_assignment_id.into_uuid().as_bytes(),
                ws_id.into_uuid().as_bytes(),
                act_id.into_uuid().as_bytes(),
                goal_id.into_uuid().as_bytes(),
                node_id.into_uuid().as_bytes(),
                agent_id.into_uuid().as_bytes(),
                session_id.into_uuid().as_bytes(),
                [0x55_u8; 32].as_slice(),
                [1_u8].as_slice(),
                [0x66_u8; 32].as_slice(),
                migration_id.as_bytes(),
                destination_id.as_bytes(),
            ],
        )?;
        connection.execute(
            "INSERT INTO effect_fact_outbox_assignment_submitted_source_ref(
                outbox_sequence, ordinal, evidence_kind, evidence_id
             ) VALUES (4, 0, 1, ?1)",
            params![source_exec_id.into_uuid().as_bytes()],
        )?;
        downgrade_root_binding_to_legacy(&connection, &layout)?;
        connection.pragma_update(None, "user_version", 77_i64)?;
        connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    }

    let db_path = layout.database_path();
    let state_dir = db_path.parent().ok_or("state dir missing")?;
    let dag_sidecar_dir = state_dir.join("dag-settled-outbox");
    let dag_run_sidecar_dir = state_dir.join("dag-run-settled-outbox");
    fs::create_dir_all(&dag_sidecar_dir)?;
    fs::create_dir_all(&dag_run_sidecar_dir)?;
    fs::write(
        dag_sidecar_dir.join("seq-5.fact"),
        encode_legacy_dag_settled_sidecar(5, migration_id, destination_id, &dag_fact),
    )?;
    fs::write(
        dag_run_sidecar_dir.join("seq-6.fact"),
        encode_legacy_dag_run_settled_sidecar(6, migration_id, destination_id, &dag_run_fact),
    )?;

    let existing = WorkspaceStateLayout::inspect_existing(&root)?
        .ok_or("existing v77 workspace layout missing")?;
    let store = WorkspaceStore::open_existing(&existing)?;
    assert_eq!(store.health()?.schema_version(), CURRENT_SCHEMA_VERSION);

    // Sidecar directories must be cleaned up post-commit once migrated into SQLite.
    assert!(
        !dag_sidecar_dir.exists(),
        "dag-settled-outbox sidecar dir survived v78 migration"
    );
    assert!(
        !dag_run_sidecar_dir.exists(),
        "dag-run-settled-outbox sidecar dir survived v78 migration"
    );

    // All 6 migrated outbox facts (kinds 0, 2, 3, 4+source_refs, 5, 6) read identically.
    let entries = store.effect_fact_outbox(0, 64)?;
    assert_eq!(entries.len(), 6);
    assert_eq!(entries[0].sequence(), 1);
    assert!(matches!(
        entries[0].fact(),
        EffectFact::ExecutionTerminal(f) if f.execution_id() == exec_id
    ));
    assert_eq!(entries[1].sequence(), 2);
    assert!(matches!(
        entries[1].fact(),
        EffectFact::AssignmentOffered(f)
            if f.assignment_id() == offered_assignment_id
                && f.credit_budget() == Some(WorkCreditBudget::Three)
    ));
    assert_eq!(entries[2].sequence(), 3);
    assert!(matches!(
        entries[2].fact(),
        EffectFact::AssignmentReviewed(f)
            if f.assignment_id() == reviewed_assignment_id
                && f.outcome() == AssignmentReviewedOutcome::Accepted
                && f.credit_budget() == Some(WorkCreditBudget::Five)
    ));
    assert_eq!(entries[3].sequence(), 4);
    assert!(matches!(
        entries[3].fact(),
        EffectFact::AssignmentSubmitted(f) if f.assignment_id() == submitted_assignment_id
    ));
    let refs = entries[3]
        .submitted_source_refs()
        .ok_or("migrated AssignmentSubmitted lost source refs")?;
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].ordinal(), 0);
    assert_eq!(
        refs[0].evidence(),
        GoalEvidenceRef::Execution(source_exec_id)
    );
    assert_eq!(entries[4].sequence(), 5);
    assert!(matches!(
        entries[4].fact(),
        EffectFact::DagSettled(f) if f.as_ref() == &dag_fact
    ));
    assert_eq!(entries[5].sequence(), 6);
    assert!(matches!(
        entries[5].fact(),
        EffectFact::DagRunSettled(f) if f.as_ref() == &dag_run_fact
    ));

    // diff_evidence row survived FK rebuild without change_sets/file_mutations.
    assert!(store.get_diff(diff_id)?.is_some());
    drop(store);

    // Verify exact table count, dropped tables, clean FK check, and no dangling triggers.
    let verify = Connection::open(existing.database_path())?;
    verify.pragma_update(None, "foreign_keys", true)?;
    assert_eq!(count_user_tables(&verify)?, EXPECTED_V79_TABLE_COUNT);
    assert_all_dropped_tables_absent(&verify)?;
    assert_no_fk_violations(&verify)?;

    // Ensure dropped retirement/origin triggers do not break writes on kept tables.
    verify.execute(
        "UPDATE agent_instances SET updated_at_ms = updated_at_ms",
        [],
    )?;
    let has_origin_col: i64 = verify.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('agent_assignments') WHERE name IN ('origin_kind', 'home_receipt_id'))",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        has_origin_col, 0,
        "legacy home_handoff columns still exist on agent_assignments"
    );

    fs::remove_dir_all(&root)?;
    Ok(())
}

#[test]
fn single_table_effect_fact_outbox_rollback_creates_no_sidecars_and_rejects_corrupt_payload()
-> TestResult {
    let (root, layout, _migration_id, _destination_id, ws_id, act_id) =
        create_delegated_v78_workspace("v78-outbox-tx", 0x7800)?;

    let db_path = layout.database_path();
    let state_dir = db_path.parent().ok_or("state dir missing")?;
    let dag_sidecar_dir = state_dir.join("dag-settled-outbox");
    let dag_run_sidecar_dir = state_dir.join("dag-run-settled-outbox");

    let dag_fact = DagSettledEffectFact::from_parts(DagSettledEffectFactParts {
        settlement_id: id(0x7810),
        workspace_id: ws_id,
        activity_id: act_id,
        goal_id: GoalId::from_uuid(id(0x7811)),
        goal_revision: GoalRevision::new(1)?,
        dag_revision: DagRevisionNumber::new(1)?,
        settled_file_count: 2,
        settled_tree_digest: [0x11; 32],
        coordinator_agent_id: AgentInstanceId::from_uuid(id(0x7812)),
        coordinator_session_id: None,
        settled_at: ts(1_000)?,
    })?;
    let dag_run_fact = DagRunSettledEffectFact::from_parts(DagRunSettledEffectFactParts {
        settlement_id: id(0x7813),
        workspace_id: ws_id,
        activity_id: Some(act_id),
        dag_run_id: DagRunId::from_uuid(id(0x7814)),
        settled_file_count: 5,
        settled_tree_digest: [0x22; 32],
        converged_diff_digest: [0x33; 32],
        coordinator_agent_id: AgentInstanceId::from_uuid(id(0x7812)),
        coordinator_session_id: Some(AgentSessionId::from_uuid(id(0x7815))),
        settled_at: ts(1_010)?,
    })?;

    // 1. Rolled-back transaction must leave zero SQLite rows AND zero sidecar files/dirs.
    {
        let mut conn = Connection::open(layout.database_path())?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        append_dag_settled(&tx, &dag_fact)?;
        let queued = enqueue_dag_run_settled(&tx, &dag_run_fact)?;
        assert!(queued.is_some());
        tx.rollback()?;
    }
    assert!(!dag_sidecar_dir.exists());
    assert!(!dag_run_sidecar_dir.exists());

    let existing =
        WorkspaceStateLayout::inspect_existing(&root)?.ok_or("existing v78 layout missing")?;
    let store = WorkspaceStore::open_existing(&existing)?;
    assert!(store.effect_fact_outbox(0, 64)?.is_empty());
    drop(store);

    // 2. Committed transaction persists both facts in SQLite alone with zero sidecars on disk.
    {
        let mut conn = Connection::open(layout.database_path())?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        append_dag_settled(&tx, &dag_fact)?;
        let queued = enqueue_dag_run_settled(&tx, &dag_run_fact)?;
        assert!(queued.is_some());
        tx.commit()?;
    }
    assert!(!dag_sidecar_dir.exists());
    assert!(!dag_run_sidecar_dir.exists());

    let store = WorkspaceStore::open_existing(&existing)?;
    let entries = store.effect_fact_outbox(0, 64)?;
    assert_eq!(entries.len(), 2);
    assert!(matches!(entries[0].fact(), EffectFact::DagSettled(f) if f.as_ref() == &dag_fact));
    assert!(
        matches!(entries[1].fact(), EffectFact::DagRunSettled(f) if f.as_ref() == &dag_run_fact)
    );
    drop(store);

    // 3. Flipping one byte of the SQLite payload BLOB fails closed on checksum mismatch.
    {
        let conn = Connection::open(layout.database_path())?;
        let mut payload: Vec<u8> = conn.query_row(
            "SELECT payload FROM effect_fact_outbox_entries ORDER BY sequence ASC LIMIT 1",
            [],
            |row| row.get(0),
        )?;
        let last = payload.last_mut().ok_or("payload empty")?;
        *last ^= 0x01;
        conn.execute(
            "UPDATE effect_fact_outbox_entries SET payload = ?1 WHERE sequence = 1",
            params![payload],
        )?;
    }

    let store = WorkspaceStore::open_existing(&existing)?;
    let err = store.effect_fact_outbox(0, 64);
    assert!(matches!(
        err,
        Err(WorkspaceStoreError::EffectFactOutbox(
            EffectFactOutboxError::CorruptRecord("effect_fact.payload_checksum")
        ))
    ));

    fs::remove_dir_all(&root)?;
    Ok(())
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Focused fail-closed v77 -> v78 negative migration suite."
)]
fn v77_migration_fails_closed_on_unretired_lineage_corrupt_verification_or_symlink_sidecar()
-> TestResult {
    // 1. Legacy home-handoff row (`origin_kind = 1`) on v77 DB fails closed (`DamagedSchema`).
    {
        let (root, layout, _, _, ws_id, act_id) =
            create_delegated_v78_workspace("v77-reject-origin", 0x7900)?;
        let conn = Connection::open(layout.database_path())?;
        conn.pragma_update(None, "foreign_keys", false)?;
        conn.execute_batch(
            "CREATE TABLE home_handoff_acceptance_outcomes (receipt_id BLOB PRIMARY KEY NOT NULL);
             ALTER TABLE agent_assignments ADD COLUMN origin_kind INTEGER NOT NULL DEFAULT 0 CHECK(origin_kind IN (0, 1));
             ALTER TABLE agent_assignments ADD COLUMN home_receipt_id BLOB REFERENCES home_handoff_acceptance_outcomes(receipt_id);",
        )?;
        let receipt_id = id(0x790A);
        conn.execute(
            "INSERT INTO home_handoff_acceptance_outcomes(receipt_id) VALUES (?1)",
            params![receipt_id.as_bytes()],
        )?;
        conn.execute(
            "INSERT INTO agent_assignments (
                assignment_id, workspace_id, activity_id, goal_id, goal_created_at_ms,
                goal_revision, dag_revision, dag_head_revision, node_id, node_revision,
                coordinator_agent_id, coordinator_session_id, coordinator_principal_kind,
                coordinator_principal_id, coordinator_revision,
                target_agent_id, target_session_id, target_principal_kind,
                target_principal_id, target_agent_revision,
                state, cancellation_requested, report,
                worktree_root_fingerprint, worktree_repository_fingerprint, worktree_baseline,
                reviewed_agent_id, reviewed_session_id, reviewed_principal_kind,
                reviewed_principal_id, reviewed_revision,
                created_at_ms, updated_at_ms, revision, credit_budget,
                origin_kind, home_receipt_id
             ) VALUES (
                ?1, ?2, ?3, ?4, 100,
                1, 1, 1, ?5, 1,
                ?6, ?7, 0, NULL, 1,
                ?8, ?9, 0, NULL, 1,
                1, 0, NULL,
                NULL, NULL, NULL,
                NULL, NULL, NULL, NULL, NULL,
                200, 200, 1, NULL,
                1, ?10
             )",
            params![
                id(0x7901).as_bytes(),
                ws_id.into_uuid().as_bytes(),
                act_id.into_uuid().as_bytes(),
                id(0x7902).as_bytes(),
                id(0x7903).as_bytes(),
                id(0x7904).as_bytes(),
                id(0x7905).as_bytes(),
                id(0x7906).as_bytes(),
                id(0x7907).as_bytes(),
                receipt_id.as_bytes(),
            ],
        )?;
        downgrade_root_binding_to_legacy(&conn, &layout)?;
        conn.pragma_update(None, "user_version", 77_i64)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(conn);

        let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
        assert!(matches!(
            WorkspaceStore::open_existing(&existing),
            Err(WorkspaceStoreError::DamagedSchema { .. })
        ));
        let verify = Connection::open(existing.database_path())?;
        let version: i64 = verify.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version, 77);
        drop(verify);
        fs::remove_dir_all(&root)?;
    }

    // 2. Non-empty `assignment_continuation_proposals` on v77 DB fails closed (`DamagedSchema`).
    {
        let (root, layout, _, _, _, _) =
            create_delegated_v78_workspace("v77-reject-continuation", 0x7920)?;
        let conn = Connection::open(layout.database_path())?;
        conn.execute_batch(
            "CREATE TABLE assignment_continuation_proposals (proposal_id BLOB PRIMARY KEY NOT NULL);
             INSERT INTO assignment_continuation_proposals(proposal_id) VALUES (X'0102030405060708090a0b0c0d0e0f10');",
        )?;
        downgrade_root_binding_to_legacy(&conn, &layout)?;
        conn.pragma_update(None, "user_version", 77_i64)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(conn);

        let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
        assert!(matches!(
            WorkspaceStore::open_existing(&existing),
            Err(WorkspaceStoreError::DamagedSchema { .. })
        ));
        let verify = Connection::open(existing.database_path())?;
        let version: i64 = verify.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version, 77);
        drop(verify);
        fs::remove_dir_all(&root)?;
    }

    // 3. Corrupt verification output pair on v77 execution_terminal outbox fails closed.
    {
        let (root, layout, migration_id, destination_id, ws_id, act_id) =
            create_delegated_v78_workspace("v77-reject-verif", 0x7940)?;
        let conn = Connection::open(layout.database_path())?;
        create_legacy_outbox_tables(&conn)?;
        conn.execute(
            "INSERT INTO effect_fact_outbox_entries(sequence, migration_id, destination_id, workspace_id, fact_kind)
             VALUES(1, ?1, ?2, ?3, ?4)",
            params![
                migration_id.as_bytes(),
                destination_id.as_bytes(),
                ws_id.into_uuid().as_bytes(),
                EXECUTION_TERMINAL_KIND,
            ],
        )?;
        // Accepted disposition (0) with output_integrity = 0 (Complete) but NULL output_fingerprint!
        conn.execute(
            "INSERT INTO effect_fact_outbox_execution_terminal(
                outbox_sequence, execution_id, activity_id, execution_revision, execution_state,
                observed_at_ms, agent_id, agent_revision, session_id, goal_id, goal_revision,
                dag_revision, node_id, node_revision,
                verification_input_id, verification_input_fingerprint,
                verification_disposition, verification_output_integrity, verification_output_fingerprint
             ) VALUES (1, ?1, ?2, 2, 2, 600, ?3, 1, ?4, ?5, 1, 1, ?6, 1, ?7, ?8, 0, 0, NULL)",
            params![
                id(0x7941).as_bytes(),
                act_id.into_uuid().as_bytes(),
                id(0x7942).as_bytes(),
                id(0x7943).as_bytes(),
                id(0x7944).as_bytes(),
                id(0x7945).as_bytes(),
                id(0x7946).as_bytes(),
                [0xAA_u8; 32].as_slice(),
            ],
        )?;
        downgrade_root_binding_to_legacy(&conn, &layout)?;
        conn.pragma_update(None, "user_version", 77_i64)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(conn);

        let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
        assert!(matches!(
            WorkspaceStore::open_existing(&existing),
            Err(WorkspaceStoreError::EffectFactOutbox(
                EffectFactOutboxError::CorruptRecord("effect_fact.verification")
            ))
        ));
        let verify = Connection::open(existing.database_path())?;
        let version: i64 = verify.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version, 77);
        drop(verify);
        fs::remove_dir_all(&root)?;
    }

    // 4. Symlinked legacy sidecar directory fails closed without following or deleting target.
    #[cfg(unix)]
    {
        let (root, layout, _, _, _, _) =
            create_delegated_v78_workspace("v77-reject-symlink-sidecar", 0x7960)?;
        let external_target = unique_root("v77-external-symlink-target")?;
        fs::create_dir_all(&external_target)?;
        let canary = external_target.join("seq-1.fact");
        fs::write(&canary, b"must-not-be-unlinked")?;

        let conn = Connection::open(layout.database_path())?;
        downgrade_root_binding_to_legacy(&conn, &layout)?;
        conn.pragma_update(None, "user_version", 77_i64)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(conn);

        let state_dir = layout
            .database_path()
            .parent()
            .ok_or("state dir missing")?
            .to_path_buf();
        std::os::unix::fs::symlink(&external_target, state_dir.join("dag-settled-outbox"))?;

        let existing = WorkspaceStateLayout::inspect_existing(&root)?.ok_or("layout missing")?;
        assert!(matches!(
            WorkspaceStore::open_existing(&existing),
            Err(WorkspaceStoreError::EffectFactOutbox(
                EffectFactOutboxError::CorruptRecord("effect_fact.dag_settled_read")
            ))
        ));
        assert!(canary.exists(), "external symlink target was touched");
        fs::remove_dir_all(&external_target)?;
        fs::remove_dir_all(&root)?;
    }

    Ok(())
}
