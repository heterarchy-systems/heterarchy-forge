use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use forge_domain::{
    ActivityId, AgentInstanceId, AgentInstanceRevision, AgentSessionId, AuthenticatedPrincipal,
    BoundedExecutionOutput, DagNodeId, DagNodeRevision, DagRevisionNumber, DirectTokenId,
    ExecutionAgentProvenance, ExecutionAttribution, ExecutionCommandId, ExecutionCompletionStatus,
    ExecutionFailureCode, ExecutionId, ExecutionLimits, ExecutionMode, ExecutionOutcome,
    ExecutionOutputChunk, ExecutionOutputCursor, ExecutionOutputEvent, ExecutionOutputGap,
    ExecutionOutputGapCause, ExecutionOutputGapParts, ExecutionOutputLimit, ExecutionOutputRead,
    ExecutionOutputSequence, ExecutionOutputStream, ExecutionPermissions,
    ExecutionRecordDefinition, ExecutionRecordLifecycle, ExecutionRequestDigest, ExecutionRevision,
    ExecutionState, ExecutionTermination, ExecutionTimeoutMillis, ExecutionTimestamps,
    FileContentHash, GoalId, GoalNodeAttribution, GoalRevision, MAX_EXECUTION_OUTPUT_READ_BYTES,
    MAX_EXECUTION_OUTPUT_READ_EVENTS, MIN_EXECUTION_OUTPUT_READ_BYTES, OAuthGrantId,
    ProjectCommandCatalogFingerprint, ProjectCommandClass, ProjectCommandEvidence,
    RegisteredExecution, TimestampMillis, WorkspaceId, WorkspaceRelativePath,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use thiserror::Error;
use uuid::Uuid;

mod observation;
pub(crate) use observation::read as observation_read;
pub use observation::{ExecutionEvidenceRead, ExecutionEvidenceRecord};
mod codec;
pub(crate) mod native_closure;
mod schema;

use codec::{
    completion_status_for_state, decode_activity_id, decode_bool, decode_execution_id,
    decode_failure, decode_mode, decode_provenance, decode_record, decode_request_digest,
    decode_state, decode_timestamp, decode_u64, decode_workspace_id, validate_byte_length,
    validate_exact_length, validate_optional_bounded_length,
};
#[cfg(test)]
use schema::validate_schema_v30;
pub(crate) use schema::{
    create_schema, migrate_output_events_to_v31, schema_objects, validate_schema,
};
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

#[derive(Debug, Error)]
pub enum ExecutionStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Verification(#[from] crate::workspace_verification::VerificationStoreError),
    #[error(transparent)]
    EffectFactOutbox(#[from] crate::workspace_effect_fact_outbox::EffectFactOutboxError),
    #[error("Execution record is missing")]
    RecordMissing,
    #[error("Execution Activity is missing")]
    ActivityMissing,
    #[error("Execution attribution does not match its Activity")]
    AttributionMismatch,
    #[error("Execution integer exceeds SQLite range")]
    IntegerOverflow,
    #[error("Execution output cursor does not refer to an exact durable event")]
    InvalidOutputCursor,
    #[error("Execution output read limits are invalid: {max_bytes} bytes, {max_events} events")]
    InvalidOutputReadLimits { max_bytes: u64, max_events: usize },
    #[error("corrupt Execution field {0}")]
    CorruptRecord(&'static str),
}

#[cfg(test)]
mod tests;
