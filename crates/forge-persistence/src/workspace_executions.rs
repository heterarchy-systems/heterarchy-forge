use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use crate::workspace_semantic_events::{
    self, SemanticEventAppend, SemanticEventKind, SemanticEventSubjects,
};
use crate::workspace_store::encode_activity_state;
use forge_domain::{
    ActivityId, ActivityState, AgentInstanceId, AgentInstanceRevision, AgentSessionId,
    AuthenticatedPrincipal, AuthorizedExecutionRead, BeginExecution, BoundedExecutionOutput,
    CompleteExecution, DagNodeId, DagNodeRevision, DagRevisionNumber, DirectTokenId,
    ExecutionAgentProvenance, ExecutionAttribution, ExecutionCommandId, ExecutionCompletionStatus,
    ExecutionFailureCode, ExecutionId, ExecutionLimits, ExecutionListLimit, ExecutionMode,
    ExecutionNativeClosureFact, ExecutionOutcome, ExecutionOutputChunk, ExecutionOutputCursor,
    ExecutionOutputEvent, ExecutionOutputGap, ExecutionOutputGapCause, ExecutionOutputGapParts,
    ExecutionOutputLimit, ExecutionOutputRead, ExecutionOutputSequence, ExecutionOutputStream,
    ExecutionPermissions, ExecutionRecordDefinition, ExecutionRecordLifecycle,
    ExecutionRequestDigest, ExecutionRevision, ExecutionState, ExecutionTermination,
    ExecutionTimeoutMillis, ExecutionTimestamps, FailExecution, FileByteCount, FileContentHash,
    GeneratedArtifactKind, GeneratedPackageManifest, GoalId, GoalNodeAttribution, GoalRevision,
    MAX_EXECUTION_OUTPUT_READ_BYTES, MAX_EXECUTION_OUTPUT_READ_EVENTS,
    MIN_EXECUTION_OUTPUT_READ_BYTES, MarkExecutionRunning, OAuthGrantId,
    ProjectCommandCatalogFingerprint, ProjectCommandClass, ProjectCommandEvidence,
    RegisteredExecution, RuntimeInstanceId, TimestampMillis, VerificationOutputAccumulator,
    VerificationRunTerminalStatus, WorkspaceId, WorkspaceRelativePath, execution_state_for_outcome,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use thiserror::Error;
use uuid::Uuid;

mod observation;
pub use observation::{ExecutionEvidenceInventory, ExecutionEvidenceRead, ExecutionEvidenceRecord};
pub(crate) use observation::{inventory as observation_inventory, read as observation_read};
mod codec;
pub(crate) mod native_closure;
mod schema;

use codec::{
    completion_status_for_state, decode_activity_id, decode_bool, decode_execution_id,
    decode_failure, decode_generated_package_manifest, decode_mode, decode_provenance,
    decode_record, decode_request_digest, decode_state, decode_timestamp, decode_u64,
    decode_workspace_id, encode_bool, encode_failure, encode_generated_artifact_kind, encode_mode,
    encode_principal, encode_project_command_class, encode_state, output_total_i64, timestamp_i64,
    validate_byte_length, validate_exact_length, validate_optional_bounded_length,
};
pub(crate) use schema::{
    create_schema, migrate_output_events_to_v31, schema_objects, validate_schema,
};
#[cfg(test)]
use schema::{normalized_sql, validate_schema_v30};
use schema::{validate_column_shape, validate_foreign_keys, validate_schema_sql};

pub(crate) const EXPECTED_EXECUTIONS_TABLE_SQL: &str = "CREATE TABLE executions (execution_id BLOB PRIMARY KEY NOT NULL CHECK(length(execution_id) = 16), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id), activity_id BLOB NOT NULL REFERENCES activities(activity_id), state INTEGER NOT NULL CHECK(state IN (0, 1, 2, 3, 4, 5, 6)), mode INTEGER NOT NULL CHECK(mode IN (0, 1)), request_digest BLOB NOT NULL CHECK(length(request_digest) = 32), cwd BLOB CHECK(cwd IS NULL OR length(cwd) BETWEEN 1 AND 4096), timeout_ms INTEGER NOT NULL CHECK(timeout_ms BETWEEN 100 AND 600000), output_limit INTEGER NOT NULL CHECK(output_limit BETWEEN 1 AND 1048576), workspace_read INTEGER NOT NULL CHECK(workspace_read IN (0, 1)), workspace_write INTEGER NOT NULL CHECK(workspace_write IN (0, 1)), network INTEGER NOT NULL CHECK(network IN (0, 1)), exit_code INTEGER CHECK(exit_code IS NULL OR exit_code BETWEEN -2147483648 AND 2147483647), signal INTEGER CHECK(signal IS NULL OR signal BETWEEN -2147483648 AND 2147483647), duration_ms INTEGER CHECK(duration_ms IS NULL OR duration_ms >= 0), stdout BLOB CHECK(stdout IS NULL OR length(stdout) <= 1048576), stdout_total_bytes INTEGER CHECK(stdout_total_bytes IS NULL OR stdout_total_bytes >= 0), stdout_truncated INTEGER CHECK(stdout_truncated IS NULL OR stdout_truncated IN (0, 1)), stderr BLOB CHECK(stderr IS NULL OR length(stderr) <= 1048576), stderr_total_bytes INTEGER CHECK(stderr_total_bytes IS NULL OR stderr_total_bytes >= 0), stderr_truncated INTEGER CHECK(stderr_truncated IS NULL OR stderr_truncated IN (0, 1)), failure_code INTEGER CHECK(failure_code IS NULL OR failure_code IN (0, 1, 2, 3, 4)), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0), revision INTEGER NOT NULL CHECK(revision >= 1), CHECK((state IN (0, 1, 6) AND exit_code IS NULL AND signal IS NULL AND duration_ms IS NULL AND stdout IS NULL AND stdout_total_bytes IS NULL AND stdout_truncated IS NULL AND stderr IS NULL AND stderr_total_bytes IS NULL AND stderr_truncated IS NULL AND failure_code IS NULL) OR (state IN (2, 4, 5) AND duration_ms IS NOT NULL AND stdout IS NOT NULL AND stdout_total_bytes IS NOT NULL AND stdout_truncated IS NOT NULL AND stderr IS NOT NULL AND stderr_total_bytes IS NOT NULL AND stderr_truncated IS NOT NULL AND failure_code IS NULL) OR (state = 3 AND ((duration_ms IS NOT NULL AND stdout IS NOT NULL AND stdout_total_bytes IS NOT NULL AND stdout_truncated IS NOT NULL AND stderr IS NOT NULL AND stderr_total_bytes IS NOT NULL AND stderr_truncated IS NOT NULL AND failure_code IS NULL) OR (exit_code IS NULL AND signal IS NULL AND duration_ms IS NULL AND stdout IS NULL AND stdout_total_bytes IS NULL AND stdout_truncated IS NULL AND stderr IS NULL AND stderr_total_bytes IS NULL AND stderr_truncated IS NULL AND failure_code IS NOT NULL)))))";
pub(crate) const EXPECTED_EXECUTIONS_ACTIVITY_INDEX_SQL: &str = "CREATE INDEX executions_activity_created_idx ON executions(activity_id, created_at_ms DESC, execution_id DESC)";
pub(crate) const EXPECTED_EXECUTIONS_STATE_INDEX_SQL: &str =
    "CREATE INDEX executions_state_updated_idx ON executions(state, updated_at_ms, execution_id)";
pub(crate) const EXPECTED_EXECUTION_PROVENANCE_TABLE_SQL: &str = "CREATE TABLE execution_provenance (execution_id BLOB PRIMARY KEY NOT NULL CHECK(length(execution_id) = 16), agent_id BLOB NOT NULL CHECK(length(agent_id) = 16), agent_revision INTEGER NOT NULL CHECK(agent_revision >= 1), principal_kind INTEGER NOT NULL CHECK(principal_kind IN (0, 1, 2)), principal_id BLOB CHECK(principal_id IS NULL OR length(principal_id) = 16), goal_id BLOB NOT NULL CHECK(length(goal_id) = 16), goal_revision INTEGER NOT NULL CHECK(goal_revision >= 1), dag_revision INTEGER NOT NULL CHECK(dag_revision >= 1), node_id BLOB NOT NULL CHECK(length(node_id) = 16), node_revision INTEGER NOT NULL CHECK(node_revision >= 1), command_id TEXT NOT NULL CHECK(length(CAST(command_id AS BLOB)) BETWEEN 1 AND 128), session_id BLOB CHECK(session_id IS NULL OR length(session_id) = 16), FOREIGN KEY(execution_id) REFERENCES executions(execution_id), FOREIGN KEY(agent_id) REFERENCES agent_instances(agent_id), FOREIGN KEY(goal_id) REFERENCES goals(goal_id), FOREIGN KEY(goal_id, dag_revision) REFERENCES goal_dag_revisions(goal_id, dag_revision), FOREIGN KEY(goal_id, dag_revision, node_id) REFERENCES goal_dag_nodes(goal_id, dag_revision, node_id), CHECK((principal_kind = 0 AND principal_id IS NULL) OR (principal_kind IN (1, 2) AND principal_id IS NOT NULL)))";
pub(crate) const EXPECTED_EXECUTION_COMMAND_EVIDENCE_TABLE_SQL: &str = "CREATE TABLE execution_command_evidence (execution_id BLOB PRIMARY KEY NOT NULL CHECK(length(execution_id) = 16), command_class INTEGER NOT NULL CHECK(command_class IN (0, 1)), catalog_fingerprint BLOB NOT NULL CHECK(length(catalog_fingerprint) = 32), FOREIGN KEY(execution_id) REFERENCES execution_provenance(execution_id))";
pub(crate) const EXPECTED_EXECUTION_GENERATED_ARTIFACTS_TABLE_SQL: &str = "CREATE TABLE execution_generated_artifacts (execution_id BLOB PRIMARY KEY NOT NULL CHECK(length(execution_id) = 16), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), artifact_kind INTEGER NOT NULL CHECK(artifact_kind = 0), content_hash BLOB NOT NULL CHECK(length(content_hash) = 32), byte_count INTEGER NOT NULL CHECK(byte_count >= 1), FOREIGN KEY(execution_id) REFERENCES executions(execution_id))";
/// Current v31 output-event schema. Gap markers must immediately follow their
/// missing range and report the exact number of omitted chunks.
pub(crate) const EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL: &str = "CREATE TABLE execution_output_events (execution_id BLOB NOT NULL CHECK(length(execution_id) = 16), sequence INTEGER NOT NULL CHECK(sequence >= 1), event_kind INTEGER NOT NULL CHECK(event_kind IN (0, 1)), stream INTEGER CHECK(stream IS NULL OR stream IN (0, 1)), bytes BLOB CHECK(bytes IS NULL OR (typeof(bytes) = 'blob' AND length(bytes) BETWEEN 1 AND 4096)), first_missing INTEGER CHECK(first_missing IS NULL OR first_missing >= 1), last_missing INTEGER CHECK(last_missing IS NULL OR last_missing >= 1), omitted_bytes INTEGER CHECK(omitted_bytes IS NULL OR omitted_bytes >= 1), omitted_chunks INTEGER CHECK(omitted_chunks IS NULL OR omitted_chunks >= 1), gap_cause INTEGER CHECK(gap_cause IS NULL OR gap_cause IN (0, 1, 2)), PRIMARY KEY(execution_id, sequence), FOREIGN KEY(execution_id) REFERENCES executions(execution_id), CHECK((event_kind = 0 AND stream IS NOT NULL AND bytes IS NOT NULL AND first_missing IS NULL AND last_missing IS NULL AND omitted_bytes IS NULL AND omitted_chunks IS NULL AND gap_cause IS NULL) OR (event_kind = 1 AND bytes IS NULL AND first_missing IS NOT NULL AND last_missing IS NOT NULL AND omitted_bytes IS NOT NULL AND omitted_chunks IS NOT NULL AND gap_cause IS NOT NULL AND first_missing <= last_missing AND sequence - 1 = last_missing AND omitted_chunks = last_missing - first_missing + 1)))";
#[cfg(test)]
const EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL_V30: &str = "CREATE TABLE execution_output_events (execution_id BLOB NOT NULL CHECK(length(execution_id) = 16), sequence INTEGER NOT NULL CHECK(sequence >= 1), event_kind INTEGER NOT NULL CHECK(event_kind IN (0, 1)), stream INTEGER CHECK(stream IS NULL OR stream IN (0, 1)), bytes BLOB CHECK(bytes IS NULL OR (typeof(bytes) = 'blob' AND length(bytes) BETWEEN 1 AND 4096)), first_missing INTEGER CHECK(first_missing IS NULL OR first_missing >= 1), last_missing INTEGER CHECK(last_missing IS NULL OR last_missing >= 1), omitted_bytes INTEGER CHECK(omitted_bytes IS NULL OR omitted_bytes >= 1), omitted_chunks INTEGER CHECK(omitted_chunks IS NULL OR omitted_chunks >= 1), gap_cause INTEGER CHECK(gap_cause IS NULL OR gap_cause IN (0, 1, 2)), PRIMARY KEY(execution_id, sequence), FOREIGN KEY(execution_id) REFERENCES executions(execution_id), CHECK((event_kind = 0 AND stream IS NOT NULL AND bytes IS NOT NULL AND first_missing IS NULL AND last_missing IS NULL AND omitted_bytes IS NULL AND omitted_chunks IS NULL AND gap_cause IS NULL) OR (event_kind = 1 AND bytes IS NULL AND first_missing IS NOT NULL AND last_missing IS NOT NULL AND omitted_bytes IS NOT NULL AND omitted_chunks IS NOT NULL AND gap_cause IS NOT NULL AND first_missing <= last_missing AND sequence > last_missing)))";

const MAX_CWD_BYTES: usize = 4_096;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

const RECORD_QUERY: &str = "SELECT
        length(CAST(e.execution_id AS BLOB)), length(CAST(e.workspace_id AS BLOB)),
        length(CAST(e.activity_id AS BLOB)), length(CAST(e.request_digest AS BLOB)),
        length(CAST(e.cwd AS BLOB)), length(CAST(e.stdout AS BLOB)), length(CAST(e.stderr AS BLOB)),
        e.execution_id, e.workspace_id, e.activity_id, e.state, e.mode, e.request_digest, e.cwd,
        e.timeout_ms, e.output_limit, e.workspace_read, e.workspace_write, e.network,
        e.exit_code, e.signal, e.duration_ms, e.stdout, e.stdout_total_bytes, e.stdout_truncated,
        e.stderr, e.stderr_total_bytes, e.stderr_truncated, e.failure_code,
        e.created_at_ms, e.updated_at_ms, e.revision,
        p.agent_id, p.agent_revision, p.principal_kind, p.principal_id,
        p.goal_id, p.goal_revision, p.dag_revision, p.node_id, p.node_revision, p.command_id,
        p.session_id,
        c.command_class, c.catalog_fingerprint
    FROM executions AS e
    LEFT JOIN execution_provenance AS p ON p.execution_id = e.execution_id
    LEFT JOIN execution_command_evidence AS c ON c.execution_id = p.execution_id";

const OUTPUT_EVENT_QUERY: &str = "SELECT execution_id, sequence, event_kind, stream, bytes,
        first_missing, last_missing, omitted_bytes, omitted_chunks, gap_cause
    FROM execution_output_events";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeginExecutionStatus {
    Created,
    Existing,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginExecutionRecord {
    status: BeginExecutionStatus,
    record: RegisteredExecution,
}

impl BeginExecutionRecord {
    pub const fn status(&self) -> BeginExecutionStatus {
        self.status
    }

    pub const fn record(&self) -> &RegisteredExecution {
        &self.record
    }
}

/// One authorized execution record and the optional generated-package
/// manifest observed from the same `SQLite` snapshot.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedExecutionSnapshot {
    record: RegisteredExecution,
    generated_package: Option<GeneratedPackageManifest>,
}

impl AuthorizedExecutionSnapshot {
    const fn new(
        record: RegisteredExecution,
        generated_package: Option<GeneratedPackageManifest>,
    ) -> Self {
        Self {
            record,
            generated_package,
        }
    }

    pub const fn record(&self) -> &RegisteredExecution {
        &self.record
    }

    pub const fn generated_package(&self) -> Option<GeneratedPackageManifest> {
        self.generated_package
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Atomic execution admission, replay check, provenance fencing, and outbox write."
)]
pub(crate) fn begin_execution_in_transaction(
    transaction: &Transaction<'_>,
    command: &BeginExecution,
) -> Result<BeginExecutionRecord, ExecutionStoreError> {
    if crate::workspace_goal_deletion::artifact_identity_is_pending(
        transaction,
        crate::workspace_goal_deletion::GoalDeletionArtifactIdentity::GeneratedPackage(
            command.id(),
        ),
    )? {
        return Err(ExecutionStoreError::IdentityConflict);
    }
    if let Some(record) = get_execution_tx(transaction, command.id())? {
        if begin_matches(&record, command) {
            if let Some(provenance) = record.provenance() {
                validate_agent_authority_in_transaction(
                    transaction,
                    command,
                    provenance,
                    command.runtime_owner(),
                )?;
            }
            return Ok(BeginExecutionRecord {
                status: BeginExecutionStatus::Existing,
                record,
            });
        }
        return Err(ExecutionStoreError::IdentityConflict);
    }
    if let Some(provenance) = command.provenance() {
        crate::workspace_home_transfers::guards::ensure_actor_open(
            transaction,
            command.workspace_id(),
            provenance.agent_id(),
            provenance.session_id(),
        )
        .map_err(|error| ExecutionStoreError::HomeTransfer(Box::new(error)))?;
    } else {
        crate::workspace_home_transfers::guards::ensure_activity_open(
            transaction,
            command.workspace_id(),
            command.activity_id(),
        )
        .map_err(|error| ExecutionStoreError::HomeTransfer(Box::new(error)))?;
    }
    let activity: Option<(Vec<u8>, i64)> = transaction
        .query_row(
            "SELECT workspace_id, state FROM activities WHERE activity_id = ?1",
            params![command.activity_id().into_uuid().as_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let (activity_workspace, activity_state) =
        activity.ok_or(ExecutionStoreError::ActivityMissing)?;
    if activity_workspace.as_slice() != command.workspace_id().into_uuid().as_bytes() {
        return Err(ExecutionStoreError::AttributionMismatch);
    }
    if activity_state != 1 {
        return Err(ExecutionStoreError::ActivityTerminal);
    }
    if let Some(provenance) = command.provenance() {
        validate_agent_authority_in_transaction(
            transaction,
            command,
            provenance,
            command.runtime_owner(),
        )?;
    }
    let cwd = command
        .cwd()
        .map(|value| value.as_path().as_os_str().as_bytes().to_vec());
    let inserted = transaction.execute(
        "INSERT INTO executions (
            execution_id, workspace_id, activity_id, state, mode, request_digest, cwd,
            timeout_ms, output_limit, workspace_read, workspace_write, network,
            created_at_ms, updated_at_ms, revision
         ) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12, 1)
         ON CONFLICT(execution_id) DO NOTHING",
        params![
            command.id().into_uuid().as_bytes(),
            command.workspace_id().into_uuid().as_bytes(),
            command.activity_id().into_uuid().as_bytes(),
            encode_mode(command.mode()),
            command.request_digest().as_bytes(),
            cwd,
            i64::try_from(command.limits().timeout().get())
                .map_err(|_| ExecutionStoreError::IntegerOverflow)?,
            i64::try_from(command.limits().output().get())
                .map_err(|_| ExecutionStoreError::IntegerOverflow)?,
            encode_bool(command.permissions().workspace_read()),
            encode_bool(command.permissions().workspace_write()),
            encode_bool(command.permissions().network()),
            timestamp_i64(command.observed_at()),
        ],
    )?;
    if inserted == 1
        && let Some(provenance) = command.provenance()
    {
        insert_provenance_in_transaction(transaction, provenance)?;
    }
    let record =
        get_execution_tx(transaction, command.id())?.ok_or(ExecutionStoreError::RecordMissing)?;
    let status = if inserted == 1 {
        BeginExecutionStatus::Created
    } else {
        BeginExecutionStatus::Existing
    };
    if inserted == 1 {
        append_execution_semantic_event(transaction, &record, SemanticEventKind::ExecutionBegun)?;
    }
    Ok(BeginExecutionRecord { status, record })
}

/// Build the semantic event subject set for one execution: the exact Goal/DAG
/// node attribution when the execution carries Agent provenance.
fn execution_semantic_subjects(record: &RegisteredExecution) -> SemanticEventSubjects {
    let Some(provenance) = record.provenance() else {
        return SemanticEventSubjects {
            execution_id: Some(record.id()),
            ..SemanticEventSubjects::NONE
        };
    };
    let attribution = provenance.attribution();
    SemanticEventSubjects {
        goal_id: Some(attribution.goal_id()),
        dag_revision: Some(attribution.dag_revision()),
        node_id: Some(attribution.node_id()),
        execution_id: Some(record.id()),
        ..SemanticEventSubjects::NONE
    }
}

/// Append one semantic event for an authoritative execution transition inside
/// the caller-owned transaction.
fn append_execution_semantic_event(
    connection: &Connection,
    record: &RegisteredExecution,
    kind: SemanticEventKind,
) -> Result<(), ExecutionStoreError> {
    workspace_semantic_events::append_semantic_event(
        connection,
        &SemanticEventAppend::new(
            kind,
            record.workspace_id(),
            execution_semantic_subjects(record),
            record.revision().get(),
            record.timestamps().updated_at(),
        ),
    )?;
    Ok(())
}

#[cfg(test)]
fn begin_execution(
    connection: &mut Connection,
    command: &BeginExecution,
) -> Result<BeginExecutionRecord, ExecutionStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let result = begin_execution_in_transaction(&transaction, command)?;
    transaction.commit()?;
    Ok(result)
}

fn begin_matches(record: &RegisteredExecution, command: &BeginExecution) -> bool {
    record.workspace_id() == command.workspace_id()
        && record.activity_id() == command.activity_id()
        && record.mode() == command.mode()
        && record.cwd() == command.cwd()
        && record.limits() == command.limits()
        && record.permissions() == command.permissions()
        && record.request_digest() == command.request_digest()
        && record.provenance() == command.provenance()
}

fn validate_agent_authority_in_transaction(
    transaction: &Transaction<'_>,
    command: &BeginExecution,
    provenance: &ExecutionAgentProvenance,
    runtime_owner: Option<RuntimeInstanceId>,
) -> Result<(), ExecutionStoreError> {
    if provenance.execution_id() != command.id() {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    }
    let _runtime_owner = runtime_owner.ok_or(ExecutionStoreError::AgentAuthorityConflict)?;
    validate_activity_authority(transaction, command)?;
    validate_agent_snapshot(transaction, command, provenance)?;
    validate_goal_dag_node(transaction, command, provenance.attribution())?;
    Ok(())
}

fn validate_activity_authority(
    transaction: &Transaction<'_>,
    command: &BeginExecution,
) -> Result<(), ExecutionStoreError> {
    let activity = transaction
        .query_row(
            "SELECT workspace_id, state
             FROM activities WHERE activity_id = ?1",
            params![command.activity_id().into_uuid().as_bytes()],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()?;
    let Some((workspace_id, state)) = activity else {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    };
    let expected_workspace = command.workspace_id().into_uuid().into_bytes();
    if workspace_id != expected_workspace || state != encode_activity_state(ActivityState::Open) {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    }
    Ok(())
}

fn validate_agent_snapshot(
    transaction: &Transaction<'_>,
    command: &BeginExecution,
    provenance: &ExecutionAgentProvenance,
) -> Result<(), ExecutionStoreError> {
    validate_current_agent_snapshot(
        transaction,
        command.workspace_id(),
        command.activity_id(),
        provenance,
    )
}

fn validate_goal_dag_node(
    transaction: &Transaction<'_>,
    command: &BeginExecution,
    attribution: GoalNodeAttribution,
) -> Result<(), ExecutionStoreError> {
    let goal = transaction
        .query_row(
            "SELECT workspace_id, activity_id, state, revision
             FROM goals WHERE goal_id = ?1",
            params![attribution.goal_id().into_uuid().as_bytes()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((workspace_id, activity_id, state, revision)) = goal else {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    };
    let expected_workspace = command.workspace_id().into_uuid().into_bytes();
    let expected_activity = command.activity_id().into_uuid().into_bytes();
    if workspace_id != expected_workspace
        || activity_id != expected_activity
        || state != 0
        || revision != attribution.expected_goal_revision().get()
    {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    }
    let dag_head: Option<i64> = transaction
        .query_row(
            "SELECT dag_revision FROM goal_dag_heads WHERE goal_id = ?1",
            params![attribution.goal_id().into_uuid().as_bytes()],
            |row| row.get(0),
        )
        .optional()?;
    if dag_head != Some(attribution.dag_revision().get()) {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    }
    let node = transaction
        .query_row(
            "SELECT node_revision, lifecycle_state
             FROM goal_dag_nodes
             WHERE goal_id = ?1 AND dag_revision = ?2 AND node_id = ?3",
            params![
                attribution.goal_id().into_uuid().as_bytes(),
                attribution.dag_revision().get(),
                attribution.node_id().into_uuid().as_bytes(),
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()?;
    if node != Some((attribution.expected_node_revision().get(), 1)) {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    }
    Ok(())
}

fn insert_provenance_in_transaction(
    transaction: &Transaction<'_>,
    provenance: &ExecutionAgentProvenance,
) -> Result<(), ExecutionStoreError> {
    let (principal_kind, principal_id) = encode_principal(provenance.principal());
    let attribution = provenance.attribution();
    let session_id = provenance
        .session_id()
        .map(|session_id| session_id.into_uuid().into_bytes().to_vec());
    transaction.execute(
        "INSERT INTO execution_provenance (
            execution_id, agent_id, agent_revision, principal_kind, principal_id,
            goal_id, goal_revision, dag_revision, node_id, node_revision, command_id, session_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            provenance.execution_id().into_uuid().as_bytes(),
            provenance.agent_id().into_uuid().as_bytes(),
            provenance.agent_revision().get(),
            principal_kind,
            principal_id,
            attribution.goal_id().into_uuid().as_bytes(),
            attribution.expected_goal_revision().get(),
            attribution.dag_revision().get(),
            attribution.node_id().into_uuid().as_bytes(),
            attribution.expected_node_revision().get(),
            provenance.command_id().as_str(),
            session_id,
        ],
    )?;
    if let Some(evidence) = provenance.project_command() {
        transaction.execute(
            "INSERT INTO execution_command_evidence (
                execution_id, command_class, catalog_fingerprint
             ) VALUES (?1, ?2, ?3)",
            params![
                provenance.execution_id().into_uuid().as_bytes(),
                encode_project_command_class(evidence.class()),
                evidence.catalog_fingerprint().hash().as_bytes(),
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn mark_execution_running(
    connection: &mut Connection,
    command: MarkExecutionRunning,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    transition_without_evidence(
        connection,
        command.id(),
        command.expected_revision(),
        command.observed_at(),
        ExecutionState::Starting,
        ExecutionState::Running,
    )
}

pub(crate) fn complete_execution(
    connection: &mut Connection,
    command: &CompleteExecution,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    complete_execution_with_native_closure(connection, command, None, None)
}

/// Complete a generated-package execution and persist its sealed manifest in
/// the same durable transaction as its terminal outcome. No successful
/// package result is exposed without its matching artifact evidence.
pub(crate) fn complete_execution_with_generated_package(
    connection: &mut Connection,
    command: &CompleteExecution,
    manifest: GeneratedPackageManifest,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    complete_execution_with_native_closure(connection, command, Some(manifest), None)
}

/// Complete an execution and, when supplied, append its native closure fact
/// in the same immediate transaction as the terminal journal.
pub(crate) fn complete_execution_with_native_closure(
    connection: &mut Connection,
    command: &CompleteExecution,
    manifest: Option<GeneratedPackageManifest>,
    closure: Option<ExecutionNativeClosureFact>,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let record = complete_execution_in_transaction(&transaction, command)?;
    if let Some(manifest) = manifest {
        validate_generated_package_completion(&record, command, manifest)?;
        append_generated_package_in_transaction(&transaction, manifest)?;
    }
    if let Some(closure) = closure {
        native_closure::append_in_transaction(&transaction, &record, &closure)?;
    }
    transaction
        .commit()
        .map_err(|source| ExecutionStoreError::CommittedUnconfirmed {
            source: Box::new(source.into()),
        })?;
    Ok(record)
}

fn complete_execution_in_transaction(
    transaction: &Transaction<'_>,
    command: &CompleteExecution,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    let current =
        get_execution_tx(transaction, command.id())?.ok_or(ExecutionStoreError::RecordMissing)?;
    validate_active_transition(
        &current,
        command.expected_revision(),
        command.observed_at(),
        ExecutionState::Running,
    )?;
    let next_revision = current
        .revision()
        .checked_next()
        .map_err(|_| ExecutionStoreError::RevisionOverflow)?;
    let outcome = command.outcome();
    let next_state = execution_state_for_outcome(outcome);
    let stdout_total = output_total_i64(outcome.stdout())?;
    let stderr_total = output_total_i64(outcome.stderr())?;
    let updated = transaction.execute(
        "UPDATE executions SET
            state = ?1, exit_code = ?2, signal = ?3, duration_ms = ?4,
            stdout = ?5, stdout_total_bytes = ?6, stdout_truncated = ?7,
            stderr = ?8, stderr_total_bytes = ?9, stderr_truncated = ?10,
            updated_at_ms = ?11, revision = ?12
         WHERE execution_id = ?13 AND state = 1 AND revision = ?14",
        params![
            encode_state(next_state),
            outcome.exit_code(),
            outcome.signal(),
            i64::try_from(outcome.duration_millis())
                .map_err(|_| ExecutionStoreError::IntegerOverflow)?,
            outcome.stdout().retained(),
            stdout_total,
            encode_bool(outcome.stdout().truncated()),
            outcome.stderr().retained(),
            stderr_total,
            encode_bool(outcome.stderr().truncated()),
            timestamp_i64(command.observed_at()),
            next_revision.get(),
            command.id().into_uuid().as_bytes(),
            command.expected_revision().get(),
        ],
    )?;
    if updated != 1 {
        return Err(ExecutionStoreError::RevisionConflict);
    }
    let record =
        get_execution_tx(transaction, command.id())?.ok_or(ExecutionStoreError::RecordMissing)?;
    let verification =
        crate::workspace_verification::finalize_in_transaction(transaction, &record)?;
    crate::workspace_effect_fact_outbox::append_execution_terminal(
        transaction,
        &record,
        verification.as_ref(),
    )?;
    append_execution_semantic_event(transaction, &record, SemanticEventKind::ExecutionTerminal)?;
    Ok(record)
}

fn validate_generated_package_completion(
    record: &RegisteredExecution,
    command: &CompleteExecution,
    manifest: GeneratedPackageManifest,
) -> Result<(), ExecutionStoreError> {
    if record.id() != manifest.execution_id()
        || record.workspace_id() != manifest.workspace_id()
        || record.state() != ExecutionState::Completed
        || execution_state_for_outcome(command.outcome()) != ExecutionState::Completed
        || manifest.kind() != GeneratedArtifactKind::MacOsInstallerPackage
        || manifest.byte_count().get() == 0
        || !matches!(
            record
                .provenance()
                .and_then(ExecutionAgentProvenance::project_command)
                .map(ProjectCommandEvidence::class),
            Some(ProjectCommandClass::GeneratedPackage)
        )
    {
        return Err(ExecutionStoreError::GeneratedArtifactConflict);
    }
    Ok(())
}

fn append_generated_package_in_transaction(
    transaction: &Transaction<'_>,
    manifest: GeneratedPackageManifest,
) -> Result<(), ExecutionStoreError> {
    transaction.execute(
        "INSERT INTO execution_generated_artifacts (
            execution_id, workspace_id, artifact_kind, content_hash, byte_count
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            manifest.execution_id().into_uuid().as_bytes(),
            manifest.workspace_id().into_uuid().as_bytes(),
            encode_generated_artifact_kind(manifest.kind()),
            manifest.content_hash().as_bytes(),
            i64::try_from(manifest.byte_count().get())
                .map_err(|_| ExecutionStoreError::IntegerOverflow)?,
        ],
    )?;
    Ok(())
}

pub(crate) fn fail_execution(
    connection: &mut Connection,
    command: FailExecution,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    fail_execution_with_native_closure(connection, command, None)
}

/// Fail an execution and, when supplied, append its native closure fact in
/// the same immediate transaction as the terminal journal.
pub(crate) fn fail_execution_with_native_closure(
    connection: &mut Connection,
    command: FailExecution,
    closure: Option<ExecutionNativeClosureFact>,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let record = fail_execution_in_transaction(&transaction, command)?;
    if let Some(closure) = closure {
        native_closure::append_in_transaction(&transaction, &record, &closure)?;
    }
    transaction
        .commit()
        .map_err(|source| ExecutionStoreError::CommittedUnconfirmed {
            source: Box::new(source.into()),
        })?;
    Ok(record)
}

fn fail_execution_in_transaction(
    transaction: &Transaction<'_>,
    command: FailExecution,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    let current =
        get_execution_tx(transaction, command.id())?.ok_or(ExecutionStoreError::RecordMissing)?;
    if !current.state().is_active() {
        return Err(ExecutionStoreError::Terminal);
    }
    validate_revision_and_timestamp(&current, command.expected_revision(), command.observed_at())?;
    let next_revision = current
        .revision()
        .checked_next()
        .map_err(|_| ExecutionStoreError::RevisionOverflow)?;
    let updated = transaction.execute(
        "UPDATE executions SET state = 3, failure_code = ?1, updated_at_ms = ?2, revision = ?3
         WHERE execution_id = ?4 AND state IN (0, 1) AND revision = ?5",
        params![
            encode_failure(command.failure_code()),
            timestamp_i64(command.observed_at()),
            next_revision.get(),
            command.id().into_uuid().as_bytes(),
            command.expected_revision().get(),
        ],
    )?;
    if updated != 1 {
        return Err(ExecutionStoreError::RevisionConflict);
    }
    let record =
        get_execution_tx(transaction, command.id())?.ok_or(ExecutionStoreError::RecordMissing)?;
    let verification =
        crate::workspace_verification::finalize_in_transaction(transaction, &record)?;
    crate::workspace_effect_fact_outbox::append_execution_terminal(
        transaction,
        &record,
        verification.as_ref(),
    )?;
    append_execution_semantic_event(transaction, &record, SemanticEventKind::ExecutionTerminal)?;
    Ok(record)
}

pub(crate) fn reconcile_interrupted_executions(
    connection: &mut Connection,
    observed_at: TimestampMillis,
    limit: ExecutionListLimit,
) -> Result<Vec<RegisteredExecution>, ExecutionStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let ids = {
        let mut statement = transaction.prepare(
            "SELECT execution_id FROM executions
             WHERE state IN (0, 1)
             ORDER BY updated_at_ms ASC, execution_id ASC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![i64::from(limit.get())], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    let mut records = Vec::with_capacity(ids.len());
    for raw_id in ids {
        let id = decode_execution_id(&raw_id)?;
        let current =
            get_execution_tx(&transaction, id)?.ok_or(ExecutionStoreError::RecordMissing)?;
        if observed_at.get() < current.timestamps().updated_at().get() {
            return Err(ExecutionStoreError::TimestampOrder);
        }
        let next_revision = current
            .revision()
            .checked_next()
            .map_err(|_| ExecutionStoreError::RevisionOverflow)?;
        let updated = transaction.execute(
            "UPDATE executions SET state = 6, updated_at_ms = ?1, revision = ?2
             WHERE execution_id = ?3 AND state IN (0, 1) AND revision = ?4",
            params![
                timestamp_i64(observed_at),
                next_revision.get(),
                id.into_uuid().as_bytes(),
                current.revision().get(),
            ],
        )?;
        if updated != 1 {
            return Err(ExecutionStoreError::RevisionConflict);
        }
        let record =
            get_execution_tx(&transaction, id)?.ok_or(ExecutionStoreError::RecordMissing)?;
        let verification =
            crate::workspace_verification::finalize_in_transaction(&transaction, &record)?;
        crate::workspace_effect_fact_outbox::append_execution_terminal(
            &transaction,
            &record,
            verification.as_ref(),
        )?;
        append_execution_semantic_event(
            &transaction,
            &record,
            SemanticEventKind::ExecutionTerminal,
        )?;
        records.push(record);
    }
    transaction.commit()?;
    Ok(records)
}

pub(crate) fn reconcile_expired_authority_executions(
    connection: &mut Connection,
    observed_at: TimestampMillis,
    limit: ExecutionListLimit,
) -> Result<Vec<RegisteredExecution>, ExecutionStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let records =
        reconcile_expired_authority_executions_in_transaction(&transaction, observed_at, limit)?;
    transaction.commit()?;
    Ok(records)
}

/// Reconcile expired-authority executions inside a caller-owned transaction.
/// Activity recovery uses this helper to preserve one atomic Activity-first,
/// Execution-second classification transaction.
pub(crate) fn reconcile_expired_authority_executions_in_transaction(
    transaction: &Transaction<'_>,
    observed_at: TimestampMillis,
    limit: ExecutionListLimit,
) -> Result<Vec<RegisteredExecution>, ExecutionStoreError> {
    let selected = select_expired_authority_executions(transaction, observed_at, limit)?;
    let mut records = Vec::with_capacity(selected.len());
    for current in selected {
        let id = current.id();
        if observed_at.get() < current.timestamps().updated_at().get() {
            return Err(ExecutionStoreError::TimestampOrder);
        }
        let next_revision = current
            .revision()
            .checked_next()
            .map_err(|_| ExecutionStoreError::RevisionOverflow)?;
        let updated = transaction.execute(
            "UPDATE executions SET state = 6, updated_at_ms = ?1, revision = ?2
             WHERE execution_id = ?3 AND state IN (0, 1) AND revision = ?4
               AND NOT EXISTS (
                   SELECT 1 FROM agent_instances AS ai
                   WHERE ai.activity_id = executions.activity_id
                     AND ai.session_id IS NOT NULL
                     AND ai.attachment_state = 0
               )",
            params![
                timestamp_i64(observed_at),
                next_revision.get(),
                id.into_uuid().as_bytes(),
                current.revision().get()
            ],
        )?;
        if updated != 1 {
            return Err(ExecutionStoreError::RevisionConflict);
        }
        let record =
            get_execution_tx(transaction, id)?.ok_or(ExecutionStoreError::RecordMissing)?;
        let verification =
            crate::workspace_verification::finalize_in_transaction(transaction, &record)?;
        crate::workspace_effect_fact_outbox::append_execution_terminal(
            transaction,
            &record,
            verification.as_ref(),
        )?;
        append_execution_semantic_event(
            transaction,
            &record,
            SemanticEventKind::ExecutionTerminal,
        )?;
        records.push(record);
    }
    Ok(records)
}

/// Capture the original ordered eligibility cohort with the canonical predicate.
pub(crate) fn select_expired_authority_executions(
    transaction: &Transaction<'_>,
    observed_at: TimestampMillis,
    limit: ExecutionListLimit,
) -> Result<Vec<RegisteredExecution>, ExecutionStoreError> {
    let query = format!(
        "{RECORD_QUERY}
         JOIN activities AS a ON a.activity_id = e.activity_id
         WHERE e.state IN (0, 1)
           AND (a.state = ?2
                OR (a.lease_until_ms IS NOT NULL AND a.lease_until_ms <= ?1))
           AND NOT EXISTS (
               SELECT 1 FROM agent_instances AS ai
               WHERE ai.activity_id = e.activity_id
                 AND ai.session_id IS NOT NULL
                 AND ai.attachment_state = 0
           )
         ORDER BY e.updated_at_ms ASC, e.execution_id ASC LIMIT ?3"
    );
    let mut statement = transaction.prepare(&query)?;
    let rows = statement.query_map(
        params![
            timestamp_i64(observed_at),
            encode_activity_state(ActivityState::Interrupted),
            i64::from(limit.get()),
        ],
        decode_record,
    )?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(ExecutionStoreError::from)
}

pub(crate) fn get_execution(
    connection: &Connection,
    id: ExecutionId,
) -> Result<Option<RegisteredExecution>, ExecutionStoreError> {
    connection
        .query_row(
            &format!("{RECORD_QUERY} WHERE e.execution_id = ?1"),
            params![id.into_uuid().as_bytes()],
            decode_record,
        )
        .optional()
        .map_err(ExecutionStoreError::from)
}

/// Read only bounded manifest metadata. The artifact path remains derived by
/// the execution runtime from the workspace and execution identities.
pub(crate) fn get_generated_package_manifest(
    connection: &Connection,
    execution_id: ExecutionId,
) -> Result<Option<GeneratedPackageManifest>, ExecutionStoreError> {
    let transaction = connection.unchecked_transaction()?;
    let record = get_execution_tx(&transaction, execution_id)?;
    let manifest = get_generated_package_manifest_tx(&transaction, execution_id, record.as_ref())?;
    transaction.commit()?;
    Ok(manifest)
}

/// Read one execution's terminal record, generated-package manifest, and
/// optional native closure fact from one durable authority snapshot.
pub(crate) fn get_native_closure_snapshot(
    connection: &Connection,
    execution_id: ExecutionId,
) -> Result<Option<native_closure::ExecutionNativeClosureSnapshot>, ExecutionStoreError> {
    native_closure::snapshot(connection, execution_id)
}

pub(crate) fn get_generated_package_manifest_tx(
    transaction: &Connection,
    execution_id: ExecutionId,
    record: Option<&RegisteredExecution>,
) -> Result<Option<GeneratedPackageManifest>, ExecutionStoreError> {
    let manifest = transaction
        .query_row(
            "SELECT workspace_id, artifact_kind, content_hash, byte_count
             FROM execution_generated_artifacts WHERE execution_id = ?1",
            params![execution_id.into_uuid().as_bytes()],
            |row| {
                let workspace_id = row.get::<_, Vec<u8>>(0)?;
                let kind = row.get::<_, i64>(1)?;
                let content_hash = row.get::<_, Vec<u8>>(2)?;
                let byte_count = row.get::<_, i64>(3)?;
                decode_generated_package_manifest(
                    execution_id,
                    &workspace_id,
                    kind,
                    &content_hash,
                    byte_count,
                )
                .map_err(to_sqlite_decode_error)
            },
        )
        .optional()
        .map_err(ExecutionStoreError::from)?;
    let record_matches = match (&manifest, record) {
        (Some(manifest), Some(record)) => {
            record.workspace_id() == manifest.workspace_id()
                && record.state() == ExecutionState::Completed
                && matches!(
                    record
                        .provenance()
                        .and_then(ExecutionAgentProvenance::project_command)
                        .map(ProjectCommandEvidence::class),
                    Some(ProjectCommandClass::GeneratedPackage)
                )
        }
        _ => false,
    };
    if manifest.is_some() && !record_matches {
        return Err(ExecutionStoreError::CorruptRecord(
            "execution_generated_artifacts.execution",
        ));
    }
    Ok(manifest)
}

/// Read one Agent-originated execution through a single durable authority
/// snapshot.
///
/// The execution provenance and the current Agent attachment/focus are
/// checked while the same `SQLite` read transaction is open. This is the
/// linearization point for authority-scoped reads and coordinator-backed
/// cancellation; callers must not split this into a preflight read followed by
/// an effect.
pub(crate) fn get_execution_authorized(
    connection: &Connection,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    execution_id: ExecutionId,
    provenance: &ExecutionAgentProvenance,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    validate_authorized_execution_id(execution_id, provenance)?;
    let transaction = connection.unchecked_transaction()?;
    let record = get_execution_authorized_tx(
        &transaction,
        workspace_id,
        activity_id,
        execution_id,
        provenance,
    )?;
    transaction.commit()?;
    Ok(record)
}

/// Read one Agent-originated execution and its optional generated-package
/// manifest through one durable authority snapshot.
pub(crate) fn get_execution_authorized_with_generated_package(
    connection: &Connection,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    execution_id: ExecutionId,
    provenance: &ExecutionAgentProvenance,
) -> Result<AuthorizedExecutionSnapshot, ExecutionStoreError> {
    validate_authorized_execution_id(execution_id, provenance)?;
    let transaction = connection.unchecked_transaction()?;
    let record = get_execution_authorized_tx(
        &transaction,
        workspace_id,
        activity_id,
        execution_id,
        provenance,
    )?;
    let generated_package =
        get_generated_package_manifest_tx(&transaction, execution_id, Some(&record))?;
    transaction.commit()?;
    Ok(AuthorizedExecutionSnapshot::new(record, generated_package))
}

/// Read one Agent-originated execution record and its bounded output from the
/// same durable `SQLite` snapshot.
pub(crate) fn read_execution_authorized(
    connection: &Connection,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    provenance: &ExecutionAgentProvenance,
    cursor: ExecutionOutputCursor,
    max_bytes: u64,
    max_events: usize,
) -> Result<AuthorizedExecutionRead, ExecutionStoreError> {
    let execution_id = provenance.execution_id();
    validate_output_read_limits(max_bytes, max_events)?;
    if cursor.execution_id() != execution_id {
        return Err(ExecutionStoreError::InvalidOutputCursor);
    }
    let transaction = connection.unchecked_transaction()?;
    let record = get_execution_authorized_tx(
        &transaction,
        workspace_id,
        activity_id,
        execution_id,
        provenance,
    )?;
    let output = read_output_events_in_transaction(&transaction, cursor, max_bytes, max_events)?;
    transaction.commit()?;
    Ok(AuthorizedExecutionRead::new(record, output))
}

fn validate_authorized_execution_id(
    execution_id: ExecutionId,
    provenance: &ExecutionAgentProvenance,
) -> Result<(), ExecutionStoreError> {
    if provenance.execution_id() == execution_id {
        Ok(())
    } else {
        Err(ExecutionStoreError::AgentAuthorityConflict)
    }
}

fn get_execution_authorized_tx(
    transaction: &Transaction<'_>,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    execution_id: ExecutionId,
    provenance: &ExecutionAgentProvenance,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    let record =
        get_execution_tx(transaction, execution_id)?.ok_or(ExecutionStoreError::RecordMissing)?;
    if record.workspace_id() != workspace_id
        || record.activity_id() != activity_id
        || !record
            .provenance()
            .is_some_and(|stored| stored.matches_actor_authority(provenance))
    {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    }
    validate_current_agent_snapshot(transaction, workspace_id, activity_id, provenance)?;
    Ok(record)
}

fn validate_current_agent_snapshot(
    transaction: &Transaction<'_>,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    provenance: &ExecutionAgentProvenance,
) -> Result<(), ExecutionStoreError> {
    let agent = transaction
        .query_row(
            "SELECT workspace_id, activity_id, revision, principal_kind,
                    principal_id, attachment_state, focus_goal_id, focus_goal_revision,
                    focus_dag_revision, focus_node_id, focus_node_revision, session_id
             FROM agent_instances WHERE agent_id = ?1",
            params![provenance.agent_id().into_uuid().as_bytes()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, Option<Vec<u8>>>(9)?,
                    row.get::<_, Option<i64>>(10)?,
                    row.get::<_, Option<Vec<u8>>>(11)?,
                ))
            },
        )
        .optional()?;
    let Some((
        actual_workspace,
        actual_activity,
        actual_revision,
        actual_principal_kind,
        actual_principal_id,
        actual_attachment_state,
        actual_goal_id,
        actual_goal_revision,
        actual_dag_revision,
        actual_node_id,
        actual_node_revision,
        actual_session_id,
    )) = agent
    else {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    };
    let attribution = provenance.attribution();
    let (expected_principal_kind, expected_principal_id) = encode_principal(provenance.principal());
    let expected_workspace = workspace_id.into_uuid().into_bytes();
    let expected_activity = activity_id.into_uuid().into_bytes();
    let Some(expected_session_id) = provenance.session_id() else {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    };
    let expected_session_id = expected_session_id.into_uuid().into_bytes();
    let expected_goal = attribution.goal_id().into_uuid().into_bytes();
    let expected_node = attribution.node_id().into_uuid().into_bytes();
    if actual_workspace != expected_workspace
        || actual_activity != expected_activity
        || actual_revision != provenance.agent_revision().get()
        || actual_principal_kind != expected_principal_kind
        || actual_principal_id != expected_principal_id
        || actual_attachment_state != 0
        || actual_goal_id.as_deref() != Some(expected_goal.as_slice())
        || actual_goal_revision != Some(attribution.expected_goal_revision().get())
        || actual_dag_revision != Some(attribution.dag_revision().get())
        || actual_node_id.as_deref() != Some(expected_node.as_slice())
        || actual_node_revision != Some(attribution.expected_node_revision().get())
        || actual_session_id.as_deref() != Some(expected_session_id.as_slice())
    {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    }
    Ok(())
}

pub(crate) fn list_executions(
    connection: &Connection,
    activity_id: ActivityId,
    limit: ExecutionListLimit,
) -> Result<Vec<RegisteredExecution>, ExecutionStoreError> {
    let mut statement = connection.prepare(&format!(
        "{RECORD_QUERY} WHERE e.activity_id = ?1
         ORDER BY e.created_at_ms DESC, e.execution_id DESC LIMIT ?2"
    ))?;
    let rows = statement.query_map(
        params![activity_id.into_uuid().as_bytes(), i64::from(limit.get())],
        decode_record,
    )?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(ExecutionStoreError::from)
}

/// Append a bounded batch of output events in one transaction with
/// exact-replay semantics for every event key.
pub(crate) fn append_output_events(
    connection: &mut Connection,
    events: &[ExecutionOutputEvent],
) -> Result<(), ExecutionStoreError> {
    if events.len() > MAX_EXECUTION_OUTPUT_READ_EVENTS {
        return Err(ExecutionStoreError::OutputBatchTooLarge {
            actual: events.len(),
            maximum: MAX_EXECUTION_OUTPUT_READ_EVENTS,
        });
    }
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut execution_states = Vec::with_capacity(events.len());
    for event in events {
        let execution_id = event.execution_id();
        if execution_states.iter().any(|(id, _)| *id == execution_id) {
            continue;
        }
        let state: Option<i64> = transaction
            .query_row(
                "SELECT state FROM executions WHERE execution_id = ?1",
                params![execution_id.into_uuid().as_bytes()],
                |row| row.get(0),
            )
            .optional()?;
        let state = decode_state(state.ok_or(ExecutionStoreError::RecordMissing)?)?;
        execution_states.push((execution_id, state));
    }
    for event in events {
        if execution_states
            .iter()
            .any(|(id, state)| *id == event.execution_id() && state.is_terminal())
        {
            match get_output_event(&transaction, event.key())? {
                Some(existing) if existing == *event => continue,
                Some(_) => return Err(ExecutionStoreError::OutputEventConflict),
                None => return Err(ExecutionStoreError::Terminal),
            }
        }
        let inserted = match event {
            ExecutionOutputEvent::Chunk(chunk) => transaction.execute(
                "INSERT INTO execution_output_events (
                    execution_id, sequence, event_kind, stream, bytes,
                    first_missing, last_missing, omitted_bytes, omitted_chunks, gap_cause
                 ) VALUES (?1, ?2, 0, ?3, ?4, NULL, NULL, NULL, NULL, NULL)
                 ON CONFLICT(execution_id, sequence) DO NOTHING",
                params![
                    chunk.execution_id().into_uuid().as_bytes(),
                    sequence_i64(chunk.sequence())?,
                    encode_stream(chunk.stream()),
                    chunk.bytes(),
                ],
            )?,
            ExecutionOutputEvent::Gap(gap) => transaction.execute(
                "INSERT INTO execution_output_events (
                    execution_id, sequence, event_kind, stream, bytes,
                    first_missing, last_missing, omitted_bytes, omitted_chunks, gap_cause
                 ) VALUES (?1, ?2, 1, ?3, NULL, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(execution_id, sequence) DO NOTHING",
                params![
                    gap.execution_id().into_uuid().as_bytes(),
                    sequence_i64(gap.sequence())?,
                    gap.stream().map(encode_stream),
                    sequence_i64(gap.first_missing())?,
                    sequence_i64(gap.last_missing())?,
                    i64::try_from(gap.omitted_bytes())
                        .map_err(|_| ExecutionStoreError::IntegerOverflow)?,
                    i64::try_from(gap.omitted_chunks())
                        .map_err(|_| ExecutionStoreError::IntegerOverflow)?,
                    encode_gap_cause(gap.cause()),
                ],
            )?,
        };
        if inserted == 0 {
            let existing = get_output_event(&transaction, event.key())?
                .ok_or(ExecutionStoreError::RecordMissing)?;
            if existing != *event {
                return Err(ExecutionStoreError::OutputEventConflict);
            }
        }
    }
    transaction
        .commit()
        .map_err(|source| ExecutionStoreError::CommittedUnconfirmed {
            source: Box::new(source.into()),
        })?;
    Ok(())
}

/// Read a deterministic, bounded prefix of one execution's durable output.
///
/// Every event charges its fixed metadata cost in addition to chunk bytes.
/// This makes a gap marker consume budget and prevents omitted output from
/// bypassing the caller's byte limit.
pub(crate) fn read_output_events(
    connection: &Connection,
    cursor: ExecutionOutputCursor,
    max_bytes: u64,
    max_events: usize,
) -> Result<ExecutionOutputRead, ExecutionStoreError> {
    validate_output_read_limits(max_bytes, max_events)?;
    let transaction = connection.unchecked_transaction()?;
    let result = read_output_events_in_transaction(&transaction, cursor, max_bytes, max_events)?;
    transaction.commit()?;
    Ok(result)
}

/// Read one output prefix only after the same `SQLite` snapshot has verified the
/// Agent authority that owns the execution.
pub(crate) fn read_output_events_authorized(
    connection: &Connection,
    activity_id: ActivityId,
    execution_id: ExecutionId,
    provenance: &ExecutionAgentProvenance,
    cursor: ExecutionOutputCursor,
    max_bytes: u64,
    max_events: usize,
) -> Result<ExecutionOutputRead, ExecutionStoreError> {
    validate_output_read_limits(max_bytes, max_events)?;
    if cursor.execution_id() != execution_id || provenance.execution_id() != execution_id {
        return Err(ExecutionStoreError::InvalidOutputCursor);
    }
    let transaction = connection.unchecked_transaction()?;
    let record =
        get_execution_tx(&transaction, execution_id)?.ok_or(ExecutionStoreError::RecordMissing)?;
    if record.activity_id() != activity_id
        || !record
            .provenance()
            .is_some_and(|stored| stored.matches_actor_authority(provenance))
    {
        return Err(ExecutionStoreError::AgentAuthorityConflict);
    }
    validate_current_agent_snapshot(&transaction, record.workspace_id(), activity_id, provenance)?;
    let result = read_output_events_in_transaction(&transaction, cursor, max_bytes, max_events)?;
    transaction.commit()?;
    Ok(result)
}

fn validate_output_read_limits(
    max_bytes: u64,
    max_events: usize,
) -> Result<(), ExecutionStoreError> {
    if !(MIN_EXECUTION_OUTPUT_READ_BYTES..=MAX_EXECUTION_OUTPUT_READ_BYTES).contains(&max_bytes)
        || max_events == 0
        || max_events > MAX_EXECUTION_OUTPUT_READ_EVENTS
    {
        return Err(ExecutionStoreError::InvalidOutputReadLimits {
            max_bytes,
            max_events,
        });
    }
    Ok(())
}

fn read_output_events_in_transaction(
    connection: &Connection,
    cursor: ExecutionOutputCursor,
    max_bytes: u64,
    max_events: usize,
) -> Result<ExecutionOutputRead, ExecutionStoreError> {
    let execution_id = cursor.execution_id();
    let state = connection
        .query_row(
            "SELECT state FROM executions WHERE execution_id = ?1",
            params![execution_id.into_uuid().as_bytes()],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    let Some(state) = state else {
        return if cursor.after_sequence() == 0 {
            Err(ExecutionStoreError::RecordMissing)
        } else {
            Err(ExecutionStoreError::InvalidOutputCursor)
        };
    };
    let state = decode_state(state)?;
    if cursor.after_sequence() > 0 {
        let cursor_exists: bool = connection.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM execution_output_events
                WHERE execution_id = ?1 AND sequence = ?2
            )",
            params![
                execution_id.into_uuid().as_bytes(),
                i64::try_from(cursor.after_sequence())
                    .map_err(|_| ExecutionStoreError::IntegerOverflow)?,
            ],
            |row| row.get(0),
        )?;
        if !cursor_exists {
            return Err(ExecutionStoreError::InvalidOutputCursor);
        }
    }
    let probe_limit = i64::try_from(max_events.saturating_add(1))
        .map_err(|_| ExecutionStoreError::IntegerOverflow)?;
    let mut statement = connection.prepare(&format!(
        "{OUTPUT_EVENT_QUERY}
         WHERE execution_id = ?1 AND sequence > ?2
         ORDER BY sequence ASC LIMIT ?3"
    ))?;
    let mut rows = statement.query(params![
        execution_id.into_uuid().as_bytes(),
        i64::try_from(cursor.after_sequence()).map_err(|_| ExecutionStoreError::IntegerOverflow)?,
        probe_limit,
    ])?;
    let mut candidates = Vec::with_capacity(max_events.saturating_add(1));
    while let Some(row) = rows.next()? {
        candidates.push(decode_output_event(row, execution_id)?);
    }

    let mut remaining = max_bytes;
    let mut events = Vec::with_capacity(candidates.len().min(max_events));
    let mut truncated = candidates.len() > max_events;
    for event in candidates.into_iter().take(max_events) {
        let cost = event.read_cost_bytes();
        if cost > remaining {
            truncated = true;
            break;
        }
        remaining = remaining.saturating_sub(cost);
        events.push(event);
    }
    let next_cursor = events.last().map_or(cursor, |event| {
        ExecutionOutputCursor::from_sequence(event.execution_id(), event.sequence())
    });
    let terminal_state = state.is_terminal().then_some(state);
    Ok(ExecutionOutputRead::from_parts(
        execution_id,
        events,
        next_cursor,
        terminal_state,
        truncated,
    ))
}

pub(crate) fn verification_output_status(
    connection: &Connection,
    execution: &RegisteredExecution,
) -> Result<VerificationRunTerminalStatus, ExecutionStoreError> {
    // Keep the finalization transaction bounded even for a malformed or very
    // fragmented ledger. Capacity and coverage loss are never successful proof.
    const MAX_AUDIT_EVENTS: u32 = 65_536;
    if !execution.state().is_terminal() {
        return Err(ExecutionStoreError::InvalidTransition);
    }
    let recovery = VerificationRunTerminalStatus::recovery_required(None, None)
        .map_err(|_| ExecutionStoreError::CorruptRecord("verification_runs.recovery"))?;
    let mut accumulator = VerificationOutputAccumulator::new(execution.id());
    let mut statement = connection.prepare(&format!(
        "{OUTPUT_EVENT_QUERY} WHERE execution_id = ?1 ORDER BY sequence ASC LIMIT ?2"
    ))?;
    let mut rows = statement.query(params![
        execution.id().into_uuid().as_bytes(),
        i64::from(MAX_AUDIT_EVENTS) + 1,
    ])?;
    let mut remaining_events = MAX_AUDIT_EVENTS;
    let mut remaining_bytes = 2 * 1024 * 1024 + u64::from(MAX_AUDIT_EVENTS) * 64;
    while let Some(row) = rows.next()? {
        if remaining_events == 0 {
            return Ok(recovery);
        }
        remaining_events -= 1;
        let event = decode_output_event(row, execution.id())?;
        let Some(remaining) = remaining_bytes.checked_sub(event.read_cost_bytes()) else {
            return Ok(recovery);
        };
        remaining_bytes = remaining;
        if accumulator.push(&event).is_err() {
            return Ok(recovery);
        }
    }
    match accumulator.finish(execution) {
        Ok(status) => Ok(status),
        Err(_) => Ok(recovery),
    }
}

fn get_output_event(
    connection: &Connection,
    key: forge_domain::ExecutionOutputEventKey,
) -> Result<Option<ExecutionOutputEvent>, ExecutionStoreError> {
    connection
        .query_row(
            &format!("{OUTPUT_EVENT_QUERY} WHERE execution_id = ?1 AND sequence = ?2"),
            params![
                key.execution_id().into_uuid().as_bytes(),
                sequence_i64(key.sequence())?,
            ],
            |row| decode_output_event(row, key.execution_id()).map_err(to_sqlite_decode_error),
        )
        .optional()
        .map_err(ExecutionStoreError::from)
}

fn decode_output_event(
    row: &Row<'_>,
    expected_execution_id: ExecutionId,
) -> Result<ExecutionOutputEvent, ExecutionStoreError> {
    let raw_execution_id = row.get::<_, Vec<u8>>(0)?;
    validate_byte_length(
        "execution_output_events.execution_id",
        raw_execution_id.len(),
        16,
    )?;
    let execution_id = decode_execution_id(&raw_execution_id)?;
    if execution_id != expected_execution_id {
        return Err(ExecutionStoreError::CorruptRecord(
            "execution_output_events.execution_id",
        ));
    }
    let sequence =
        ExecutionOutputSequence::new(decode_u64("execution_output_events.sequence", row.get(1)?)?)
            .map_err(|_| ExecutionStoreError::CorruptRecord("execution_output_events.sequence"))?;
    let event_kind = row.get::<_, i64>(2)?;
    let stream = row.get::<_, Option<i64>>(3)?;
    let bytes = row.get::<_, Option<Vec<u8>>>(4)?;
    let first_missing = row.get::<_, Option<i64>>(5)?;
    let last_missing = row.get::<_, Option<i64>>(6)?;
    let omitted_bytes = row.get::<_, Option<i64>>(7)?;
    let omitted_chunks = row.get::<_, Option<i64>>(8)?;
    let gap_cause = row.get::<_, Option<i64>>(9)?;
    match event_kind {
        0 => {
            if first_missing.is_some()
                || last_missing.is_some()
                || omitted_bytes.is_some()
                || omitted_chunks.is_some()
                || gap_cause.is_some()
            {
                return Err(ExecutionStoreError::CorruptRecord(
                    "execution_output_events.chunk_shape",
                ));
            }
            let stream = decode_stream(stream)?.ok_or(ExecutionStoreError::CorruptRecord(
                "execution_output_events.stream",
            ))?;
            let bytes = bytes.ok_or(ExecutionStoreError::CorruptRecord(
                "execution_output_events.bytes",
            ))?;
            let chunk = ExecutionOutputChunk::new(execution_id, sequence, stream, &bytes)
                .map_err(|_| ExecutionStoreError::CorruptRecord("execution_output_events.bytes"))?;
            Ok(ExecutionOutputEvent::Chunk(chunk))
        }
        1 => {
            if bytes.is_some() {
                return Err(ExecutionStoreError::CorruptRecord(
                    "execution_output_events.gap_shape",
                ));
            }
            let first_missing =
                decode_required_u64("execution_output_events.first_missing", first_missing)?;
            let last_missing =
                decode_required_u64("execution_output_events.last_missing", last_missing)?;
            let omitted_bytes =
                decode_required_u64("execution_output_events.omitted_bytes", omitted_bytes)?;
            let omitted_chunks =
                decode_required_u64("execution_output_events.omitted_chunks", omitted_chunks)?;
            let cause = decode_gap_cause(gap_cause)?;
            let gap = ExecutionOutputGap::new(
                execution_id,
                sequence,
                ExecutionOutputGapParts::new(
                    ExecutionOutputSequence::new(first_missing).map_err(|_| {
                        ExecutionStoreError::CorruptRecord("execution_output_events.first_missing")
                    })?,
                    ExecutionOutputSequence::new(last_missing).map_err(|_| {
                        ExecutionStoreError::CorruptRecord("execution_output_events.last_missing")
                    })?,
                    decode_stream(stream)?,
                    omitted_bytes,
                    omitted_chunks,
                    cause,
                ),
            )
            .map_err(|_| ExecutionStoreError::CorruptRecord("execution_output_events.gap"))?;
            Ok(ExecutionOutputEvent::Gap(gap))
        }
        _ => Err(ExecutionStoreError::CorruptRecord(
            "execution_output_events.event_kind",
        )),
    }
}

fn to_sqlite_decode_error(error: ExecutionStoreError) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(error))
}

fn sequence_i64(sequence: ExecutionOutputSequence) -> Result<i64, ExecutionStoreError> {
    i64::try_from(sequence.get()).map_err(|_| ExecutionStoreError::IntegerOverflow)
}

const fn encode_stream(stream: ExecutionOutputStream) -> i64 {
    match stream {
        ExecutionOutputStream::Stdout => 0,
        ExecutionOutputStream::Stderr => 1,
    }
}

fn decode_stream(value: Option<i64>) -> Result<Option<ExecutionOutputStream>, ExecutionStoreError> {
    match value {
        None => Ok(None),
        Some(0) => Ok(Some(ExecutionOutputStream::Stdout)),
        Some(1) => Ok(Some(ExecutionOutputStream::Stderr)),
        Some(_) => Err(ExecutionStoreError::CorruptRecord(
            "execution_output_events.stream",
        )),
    }
}

const fn encode_gap_cause(value: ExecutionOutputGapCause) -> i64 {
    match value {
        ExecutionOutputGapCause::Backpressure => 0,
        ExecutionOutputGapCause::OutputLimit => 1,
        ExecutionOutputGapCause::BackpressureAndOutputLimit => 2,
    }
}

fn decode_gap_cause(value: Option<i64>) -> Result<ExecutionOutputGapCause, ExecutionStoreError> {
    match value {
        Some(0) => Ok(ExecutionOutputGapCause::Backpressure),
        Some(1) => Ok(ExecutionOutputGapCause::OutputLimit),
        Some(2) => Ok(ExecutionOutputGapCause::BackpressureAndOutputLimit),
        _ => Err(ExecutionStoreError::CorruptRecord(
            "execution_output_events.gap_cause",
        )),
    }
}

fn decode_required_u64(
    field: &'static str,
    value: Option<i64>,
) -> Result<u64, ExecutionStoreError> {
    value
        .ok_or(ExecutionStoreError::CorruptRecord(field))
        .and_then(|value| decode_u64(field, value))
}

fn transition_without_evidence(
    connection: &mut Connection,
    id: ExecutionId,
    expected_revision: ExecutionRevision,
    observed_at: TimestampMillis,
    expected_state: ExecutionState,
    next_state: ExecutionState,
) -> Result<RegisteredExecution, ExecutionStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = get_execution_tx(&transaction, id)?.ok_or(ExecutionStoreError::RecordMissing)?;
    validate_active_transition(&current, expected_revision, observed_at, expected_state)?;
    let next_revision = current
        .revision()
        .checked_next()
        .map_err(|_| ExecutionStoreError::RevisionOverflow)?;
    let updated = transaction.execute(
        "UPDATE executions SET state = ?1, updated_at_ms = ?2, revision = ?3
         WHERE execution_id = ?4 AND state = ?5 AND revision = ?6",
        params![
            encode_state(next_state),
            timestamp_i64(observed_at),
            next_revision.get(),
            id.into_uuid().as_bytes(),
            encode_state(expected_state),
            expected_revision.get(),
        ],
    )?;
    if updated != 1 {
        return Err(ExecutionStoreError::RevisionConflict);
    }
    let record = get_execution_tx(&transaction, id)?.ok_or(ExecutionStoreError::RecordMissing)?;
    transaction.commit()?;
    Ok(record)
}

fn validate_active_transition(
    current: &RegisteredExecution,
    expected_revision: ExecutionRevision,
    observed_at: TimestampMillis,
    expected_state: ExecutionState,
) -> Result<(), ExecutionStoreError> {
    if current.state() != expected_state {
        return if current.state().is_terminal() {
            Err(ExecutionStoreError::Terminal)
        } else {
            Err(ExecutionStoreError::InvalidTransition)
        };
    }
    validate_revision_and_timestamp(current, expected_revision, observed_at)
}

fn validate_revision_and_timestamp(
    current: &RegisteredExecution,
    expected_revision: ExecutionRevision,
    observed_at: TimestampMillis,
) -> Result<(), ExecutionStoreError> {
    if current.revision() != expected_revision {
        return Err(ExecutionStoreError::RevisionConflict);
    }
    if observed_at.get() < current.timestamps().updated_at().get() {
        return Err(ExecutionStoreError::TimestampOrder);
    }
    Ok(())
}

pub(crate) fn get_execution_tx(
    transaction: &Connection,
    id: ExecutionId,
) -> Result<Option<RegisteredExecution>, ExecutionStoreError> {
    transaction
        .query_row(
            &format!("{RECORD_QUERY} WHERE e.execution_id = ?1"),
            params![id.into_uuid().as_bytes()],
            decode_record,
        )
        .optional()
        .map_err(ExecutionStoreError::from)
}

#[derive(Debug, Error)]
pub enum ExecutionStoreError {
    #[error(transparent)]
    HomeTransfer(#[from] Box<crate::HomeTransferStoreError>),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Verification(#[from] crate::workspace_verification::VerificationStoreError),
    #[error(transparent)]
    SemanticEvents(#[from] crate::SemanticEventError),
    #[error(transparent)]
    EffectFactOutbox(#[from] crate::workspace_effect_fact_outbox::EffectFactOutboxError),
    #[error("execution journal commit requires durable readback")]
    CommittedUnconfirmed {
        #[source]
        source: Box<ExecutionStoreError>,
    },
    #[error("Execution identity conflicts with an existing record")]
    IdentityConflict,
    #[error(
        "Agent execution authority does not match the durable Activity, Agent, Goal, DAG, or Node"
    )]
    AgentAuthorityConflict,
    #[error("Execution record is missing")]
    RecordMissing,
    #[error("Execution Activity is missing")]
    ActivityMissing,
    #[error("Execution Activity is terminal")]
    ActivityTerminal,
    #[error("Execution attribution does not match its Activity")]
    AttributionMismatch,
    #[error("Execution is terminal")]
    Terminal,
    #[error("Execution transition is invalid")]
    InvalidTransition,
    #[error("Execution revision is stale")]
    RevisionConflict,
    #[error("Execution revision overflowed")]
    RevisionOverflow,
    #[error("Generated package artifact does not match the successful sealed execution")]
    GeneratedArtifactConflict,
    #[error("native closure fact already exists for the execution")]
    NativeClosureAlreadyExists,
    #[error("native closure fact does not match the terminal execution record")]
    NativeClosureConflict,
    #[error("native closure output cursor does not match the durable output ledger")]
    NativeClosureOutputConflict,
    #[error("native closure fact does not match the generated-package evidence")]
    NativeClosureArtifactConflict,
    #[error("Execution timestamp precedes durable state")]
    TimestampOrder,
    #[error("Execution integer exceeds SQLite range")]
    IntegerOverflow,
    #[error("Execution output event conflicts with an existing sequence")]
    OutputEventConflict,
    #[error("Execution output batch has {actual} events; maximum is {maximum}")]
    OutputBatchTooLarge { actual: usize, maximum: usize },
    #[error("Execution output cursor does not refer to an exact durable event")]
    InvalidOutputCursor,
    #[error("Execution output read limits are invalid: {max_bytes} bytes, {max_events} events")]
    InvalidOutputReadLimits { max_bytes: u64, max_events: usize },
    #[error("corrupt Execution field {0}")]
    CorruptRecord(&'static str),
}

#[cfg(test)]
mod tests;
