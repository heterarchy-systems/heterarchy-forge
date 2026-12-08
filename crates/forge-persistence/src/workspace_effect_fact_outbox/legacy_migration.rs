//! Roll-forward migration from legacy v40..=v77 multi-table `effect_fact_outbox_*`
//! plus `.fact` binary sidecar files (`dag-settled-outbox/`, `dag-run-settled-outbox/`)
//! into the single transactional v78 `effect_fact_outbox_entries` table.
//!
//! Filesystem reads of legacy `.fact` sidecars happen strictly BEFORE the SQLite
//! write transaction opens (`preload_legacy_settled_sidecars`), and best-effort
//! removal of empty/obsolete sidecar directories happens strictly AFTER commit
//! (`cleanup_legacy_sidecar_dirs`).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use forge_domain::{
    ActivityId, ActivityLeaseRevision, AgentAssignmentId, AgentInstanceId, AgentInstanceRevision,
    AgentSessionId, ApprovalRequestId, ChangeSetId, ChangeSetRevision, ChangeSetState,
    CheckpointId, DagNodeId, DagNodeRevision, DagRevisionNumber, DagRunId, DiffEvidenceState,
    DiffId, DiffRevision, ExecutionId, ExecutionRevision, ExecutionState, FileMutationFailureCode,
    GoalEvidenceRef, GoalId, GoalRevision, MAX_AGENT_ASSIGNMENT_SOURCES, RuntimeInstanceId,
    TimestampMillis, VerificationInputFingerprint, VerificationInputId,
    VerificationOutputFingerprint, VerificationOutputIntegrity, VerificationRunDisposition,
    WorkCreditBudget, WorkspaceId, WorkspaceRevision,
};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::assignment_submitted::{
    AssignmentSubmittedEffectFact, AssignmentSubmittedSourceRef, SubmissionSources,
    validate_source_refs_for_fact,
};
use super::codec::{SliceReader, encode_payload, entity_id_for_fact};
use super::dag_settled::{DagSettledEffectFact, DagSettledEffectFactParts};
use super::{
    ASSIGNMENT_OFFERED_KIND, ASSIGNMENT_REVIEWED_KIND, ASSIGNMENT_SUBMITTED_KIND,
    AssignmentOfferedEffectFact, AssignmentReviewedEffectFact, AssignmentReviewedOutcome,
    CHANGE_SET_TERMINAL_KIND, ChangeSetTerminalEffectFact, DAG_SETTLED_KIND, DIGEST_BYTES,
    ENTRIES_SQL, EXECUTION_TERMINAL_KIND, EffectFact, EffectFactOutboxError,
    EffectFactVerificationEvidence, ExecutionTerminalEffectFact, UUID_BYTES,
    WORKSPACE_SEQUENCE_INDEX_SQL, decode_uuid,
};
use crate::dag_run_settled::{
    DAG_RUN_SETTLED_KIND, DagRunSettledEffectFact, DagRunSettledEffectFactParts,
};

const DAG_SETTLED_SUBDIR: &str = "dag-settled-outbox";
const DAG_RUN_SETTLED_SUBDIR: &str = "dag-run-settled-outbox";
const DAG_SETTLED_MAGIC: [u8; 8] = *b"FGDSFCT1";
const DAG_RUN_SETTLED_MAGIC: [u8; 8] = *b"FGDRFCT1";
const DAG_SETTLED_RECORD_LEN: usize = 209 + DIGEST_BYTES;
const DAG_RUN_SETTLED_RECORD_LEN: usize = 226 + DIGEST_BYTES;

const LEGACY_CHILD_TABLES: [&str; 6] = [
    "effect_fact_outbox_assignment_submitted_source_ref",
    "effect_fact_outbox_assignment_submitted",
    "effect_fact_outbox_assignment_offered",
    "effect_fact_outbox_assignment_review",
    "effect_fact_outbox_change_set",
    "effect_fact_outbox_execution_terminal",
];

#[derive(Debug, Default)]
pub(crate) struct PreloadedLegacySidecars {
    records: BTreeMap<(i64, i64), Vec<u8>>,
    sidecar_dirs: Vec<PathBuf>,
}

impl PreloadedLegacySidecars {
    /// Best-effort post-commit cleanup of obsolete legacy `.fact` sidecar
    /// directories after their records are durably committed in SQLite.
    ///
    /// Never follows symlinks and never recursively deletes unknown trees:
    /// only `symlink_metadata`-verified regular `seq-*.fact` files (`nlink == 1`)
    /// inside a real directory are unlinked before a non-recursive `remove_dir`.
    pub(crate) fn cleanup_after_commit(&self) {
        for dir in &self.sidecar_dirs {
            cleanup_confined_sidecar_dir(dir);
        }
    }
}

fn is_legacy_seq_fact_filename(file_name: &OsStr) -> bool {
    let Some(name) = file_name.to_str() else {
        return false;
    };
    let Some(digits) = name
        .strip_prefix("seq-")
        .and_then(|rest| rest.strip_suffix(".fact"))
    else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_confined_regular_fact_file(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        return false;
    }
    true
}

fn cleanup_confined_sidecar_dir(dir: &Path) {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !is_legacy_seq_fact_filename(&entry.file_name()) {
            continue;
        }
        let entry_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if is_confined_regular_fact_file(&meta) {
            let _ = fs::remove_file(&entry_path);
        }
    }
    let _ = fs::remove_dir(dir);
}

fn ensure_confined_sidecar_dir_if_present(
    dir: &Path,
    corrupt_tag: &'static str,
) -> Result<bool, EffectFactOutboxError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                Err(EffectFactOutboxError::CorruptRecord(corrupt_tag))
            } else {
                Ok(true)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(EffectFactOutboxError::CorruptRecord(corrupt_tag)),
    }
}

fn open_confined_fact_file(
    path: &Path,
    missing_err: &'static str,
    read_err: &'static str,
) -> Result<File, EffectFactOutboxError> {
    let path_meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            EffectFactOutboxError::CorruptRecord(missing_err)
        } else {
            EffectFactOutboxError::CorruptRecord(read_err)
        }
    })?;
    if !is_confined_regular_fact_file(&path_meta) {
        return Err(EffectFactOutboxError::CorruptRecord(read_err));
    }
    let file = File::open(path).map_err(|_| EffectFactOutboxError::CorruptRecord(missing_err))?;
    let open_meta = file
        .metadata()
        .map_err(|_| EffectFactOutboxError::CorruptRecord(read_err))?;
    if !is_confined_regular_fact_file(&open_meta) {
        return Err(EffectFactOutboxError::CorruptRecord(read_err));
    }
    #[cfg(unix)]
    if open_meta.dev() != path_meta.dev() || open_meta.ino() != path_meta.ino() {
        return Err(EffectFactOutboxError::CorruptRecord(read_err));
    }
    Ok(file)
}

fn table_exists(connection: &Connection, table: &str) -> Result<bool, EffectFactOutboxError> {
    let exists: i64 = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        params![table],
        |row| row.get(0),
    )?;
    Ok(exists != 0)
}

fn entries_has_payload_column(connection: &Connection) -> Result<bool, EffectFactOutboxError> {
    let mut stmt = connection.prepare("PRAGMA table_info(effect_fact_outbox_entries)")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == "payload" {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Inspect a pre-v78 database BEFORE opening a write transaction and preload
/// any existing `DAG_SETTLED_KIND=5` / `DAG_RUN_SETTLED_KIND=6` `.fact` sidecar
/// files from disk so migration never performs filesystem I/O inside a SQLite
/// write transaction.
pub(crate) fn preload_legacy_settled_sidecars(
    connection: &Connection,
) -> Result<PreloadedLegacySidecars, EffectFactOutboxError> {
    let mut result = PreloadedLegacySidecars::default();
    let state_dir = connection
        .path()
        .filter(|path| !path.is_empty())
        .and_then(|path| Path::new(path).parent().map(Path::to_path_buf));

    if let Some(dir) = &state_dir {
        let dag_dir = dir.join(DAG_SETTLED_SUBDIR);
        let dag_run_dir = dir.join(DAG_RUN_SETTLED_SUBDIR);
        ensure_confined_sidecar_dir_if_present(&dag_dir, "effect_fact.dag_settled_read")?;
        ensure_confined_sidecar_dir_if_present(&dag_run_dir, "effect_fact.dag_run_settled_read")?;
        result.sidecar_dirs.push(dag_dir);
        result.sidecar_dirs.push(dag_run_dir);
    }

    if !table_exists(connection, "effect_fact_outbox_entries")?
        || entries_has_payload_column(connection)?
    {
        return Ok(result);
    }

    let mut stmt = connection.prepare(
        "SELECT sequence, fact_kind FROM effect_fact_outbox_entries
         WHERE fact_kind IN (5, 6) ORDER BY sequence ASC",
    )?;
    let rows = stmt
        .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        return Ok(result);
    }
    let Some(state_dir) = state_dir else {
        return Err(EffectFactOutboxError::CorruptRecord("effect_fact.db_path"));
    };
    for (sequence, fact_kind) in rows {
        let (subdir, expected_len, missing_err, read_err, length_err) = match fact_kind {
            DAG_SETTLED_KIND => (
                DAG_SETTLED_SUBDIR,
                DAG_SETTLED_RECORD_LEN,
                "effect_fact.dag_settled_missing",
                "effect_fact.dag_settled_read",
                "effect_fact.dag_settled_length",
            ),
            DAG_RUN_SETTLED_KIND => (
                DAG_RUN_SETTLED_SUBDIR,
                DAG_RUN_SETTLED_RECORD_LEN,
                "effect_fact.dag_run_settled_missing",
                "effect_fact.dag_run_settled_read",
                "effect_fact.dag_run_settled_length",
            ),
            _ => continue,
        };
        let sidecar_dir = state_dir.join(subdir);
        if !ensure_confined_sidecar_dir_if_present(&sidecar_dir, read_err)? {
            return Err(EffectFactOutboxError::CorruptRecord(missing_err));
        }
        let path = sidecar_dir.join(format!("seq-{sequence}.fact"));
        let file = open_confined_fact_file(&path, missing_err, read_err)?;
        let mut buf = Vec::with_capacity(expected_len + 1);
        file.take((expected_len + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|_| EffectFactOutboxError::CorruptRecord(read_err))?;
        if buf.len() != expected_len {
            return Err(EffectFactOutboxError::CorruptRecord(length_err));
        }
        result.records.insert((fact_kind, sequence), buf);
    }
    Ok(result)
}

/// Migrate any pre-v78 `effect_fact_outbox_*` tables and preloaded `.fact`
/// sidecar payloads into the single v78 `effect_fact_outbox_entries` table
/// inside the caller's active transaction, preserving exact sequences.
#[allow(
    clippy::too_many_lines,
    reason = "Single atomic multi-kind legacy outbox migration dispatch."
)]
pub(crate) fn migrate_to_v78(
    connection: &Connection,
    preloaded: &PreloadedLegacySidecars,
) -> Result<(), EffectFactOutboxError> {
    if !table_exists(connection, "effect_fact_outbox_entries")? {
        for table in LEGACY_CHILD_TABLES {
            connection.execute_batch(&format!("DROP TABLE IF EXISTS {table}"))?;
        }
        connection.execute_batch(ENTRIES_SQL)?;
        connection.execute_batch(WORKSPACE_SEQUENCE_INDEX_SQL)?;
        return Ok(());
    }
    if entries_has_payload_column(connection)? {
        for table in LEGACY_CHILD_TABLES {
            connection.execute_batch(&format!("DROP TABLE IF EXISTS {table}"))?;
        }
        return Ok(());
    }

    let mut stmt = connection.prepare(
        "SELECT sequence, substr(migration_id,1,17), substr(destination_id,1,17),
                substr(workspace_id,1,17), fact_kind
         FROM effect_fact_outbox_entries
         ORDER BY sequence ASC",
    )?;
    let headers = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    let mut migrated = Vec::with_capacity(headers.len());
    for (sequence, raw_migration, raw_destination, raw_workspace, fact_kind) in headers {
        let migration_id = decode_uuid(&raw_migration, "effect_fact.migration_id")?;
        let destination_id = decode_uuid(&raw_destination, "effect_fact.destination_id")?;
        let workspace_id =
            WorkspaceId::from_uuid(decode_uuid(&raw_workspace, "effect_fact.workspace_id")?);
        let (fact, source_refs) = match fact_kind {
            EXECUTION_TERMINAL_KIND => (
                EffectFact::ExecutionTerminal(Box::new(load_legacy_execution_terminal(
                    connection, sequence,
                )?)),
                None,
            ),
            CHANGE_SET_TERMINAL_KIND => (
                EffectFact::ChangeSetTerminal(Box::new(load_legacy_change_set_terminal(
                    connection,
                    sequence,
                    workspace_id,
                )?)),
                None,
            ),
            ASSIGNMENT_REVIEWED_KIND => (
                EffectFact::AssignmentReviewed(Box::new(load_legacy_assignment_reviewed(
                    connection,
                    sequence,
                    workspace_id,
                )?)),
                None,
            ),
            ASSIGNMENT_OFFERED_KIND => (
                EffectFact::AssignmentOffered(Box::new(load_legacy_assignment_offered(
                    connection,
                    sequence,
                    workspace_id,
                )?)),
                None,
            ),
            ASSIGNMENT_SUBMITTED_KIND => {
                let (fact, refs) = load_legacy_assignment_submitted(
                    connection,
                    sequence,
                    migration_id,
                    destination_id,
                    workspace_id,
                )?;
                (EffectFact::AssignmentSubmitted(Box::new(fact)), refs)
            }
            DAG_SETTLED_KIND => {
                let bytes = preloaded.records.get(&(DAG_SETTLED_KIND, sequence)).ok_or(
                    EffectFactOutboxError::CorruptRecord("effect_fact.dag_settled_missing"),
                )?;
                let fact = decode_legacy_dag_settled_sidecar(
                    bytes,
                    sequence,
                    migration_id,
                    destination_id,
                    workspace_id,
                )?;
                (EffectFact::DagSettled(Box::new(fact)), None)
            }
            DAG_RUN_SETTLED_KIND => {
                let bytes = preloaded
                    .records
                    .get(&(DAG_RUN_SETTLED_KIND, sequence))
                    .ok_or(EffectFactOutboxError::CorruptRecord(
                        "effect_fact.dag_run_settled_missing",
                    ))?;
                let fact = decode_legacy_dag_run_settled_sidecar(
                    bytes,
                    sequence,
                    migration_id,
                    destination_id,
                    workspace_id,
                )?;
                (EffectFact::DagRunSettled(Box::new(fact)), None)
            }
            _ => {
                return Err(EffectFactOutboxError::CorruptRecord(
                    "effect_fact.fact_kind",
                ));
            }
        };
        let entity_id = entity_id_for_fact(&fact);
        let payload = encode_payload(&fact, source_refs.as_deref())?;
        migrated.push((
            sequence,
            migration_id,
            destination_id,
            workspace_id,
            fact_kind,
            entity_id,
            payload,
        ));
    }

    for table in LEGACY_CHILD_TABLES {
        connection.execute_batch(&format!("DROP TABLE IF EXISTS {table}"))?;
    }
    connection.execute_batch(
        "DROP INDEX IF EXISTS effect_fact_outbox_workspace_sequence_idx;
         DROP TABLE effect_fact_outbox_entries;",
    )?;
    connection.execute_batch(ENTRIES_SQL)?;
    connection.execute_batch(WORKSPACE_SEQUENCE_INDEX_SQL)?;

    let mut insert = connection.prepare(
        "INSERT INTO effect_fact_outbox_entries(
            sequence, migration_id, destination_id, workspace_id, fact_kind, entity_id, payload
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    for (sequence, migration_id, destination_id, workspace_id, fact_kind, entity_id, payload) in
        migrated
    {
        insert.execute(params![
            sequence,
            migration_id.as_bytes(),
            destination_id.as_bytes(),
            workspace_id.into_uuid().as_bytes(),
            fact_kind,
            entity_id.as_bytes(),
            payload.as_slice(),
        ])?;
    }
    Ok(())
}

fn load_legacy_execution_terminal(
    connection: &Connection,
    sequence: i64,
) -> Result<ExecutionTerminalEffectFact, EffectFactOutboxError> {
    let raw = connection.query_row(
        "SELECT substr(execution_id,1,17),substr(activity_id,1,17),execution_revision,execution_state,observed_at_ms,substr(agent_id,1,17),agent_revision,substr(session_id,1,17),substr(goal_id,1,17),goal_revision,dag_revision,substr(node_id,1,17),node_revision,substr(verification_input_id,1,17),substr(verification_input_fingerprint,1,33),verification_disposition,verification_output_integrity,substr(verification_output_fingerprint,1,33) FROM effect_fact_outbox_execution_terminal WHERE outbox_sequence=?1",
        params![sequence],
        |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?, row.get::<_, i64>(4)?, row.get::<_, Vec<u8>>(5)?,
                row.get::<_, i64>(6)?, row.get::<_, Option<Vec<u8>>>(7)?, row.get::<_, Vec<u8>>(8)?,
                row.get::<_, i64>(9)?, row.get::<_, i64>(10)?, row.get::<_, Vec<u8>>(11)?,
                row.get::<_, i64>(12)?, row.get::<_, Option<Vec<u8>>>(13)?, row.get::<_, Option<Vec<u8>>>(14)?,
                row.get::<_, Option<i64>>(15)?, row.get::<_, Option<i64>>(16)?, row.get::<_, Option<Vec<u8>>>(17)?,
            ))
        },
    )?;
    let verification = decode_legacy_verification(raw.13, raw.14, raw.15, raw.16, raw.17)?;
    let state = match raw.3 {
        2 => ExecutionState::Completed,
        3 => ExecutionState::Failed,
        4 => ExecutionState::TimedOut,
        5 => ExecutionState::Cancelled,
        6 => ExecutionState::Interrupted,
        _ => {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.execution_state",
            ));
        }
    };
    Ok(ExecutionTerminalEffectFact::from_persisted_parts(
        ExecutionId::from_uuid(decode_uuid(&raw.0, "effect_fact.execution_id")?),
        ActivityId::from_uuid(decode_uuid(&raw.1, "effect_fact.activity_id")?),
        ExecutionRevision::new(raw.2)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.execution_revision"))?,
        state,
        TimestampMillis::new(raw.4)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.observed_at"))?,
        AgentInstanceId::from_uuid(decode_uuid(&raw.5, "effect_fact.agent_id")?),
        AgentInstanceRevision::new(raw.6)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.agent_revision"))?,
        raw.7
            .map(|v| decode_uuid(&v, "effect_fact.session_id").map(AgentSessionId::from_uuid))
            .transpose()?,
        GoalId::from_uuid(decode_uuid(&raw.8, "effect_fact.goal_id")?),
        GoalRevision::new(raw.9)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.goal_revision"))?,
        DagRevisionNumber::new(raw.10)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.dag_revision"))?,
        DagNodeId::from_uuid(decode_uuid(&raw.11, "effect_fact.node_id")?),
        DagNodeRevision::new(raw.12)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.node_revision"))?,
        verification,
    ))
}

fn decode_legacy_verification(
    input_id: Option<Vec<u8>>,
    input_fingerprint: Option<Vec<u8>>,
    disposition: Option<i64>,
    output_integrity: Option<i64>,
    output_fingerprint: Option<Vec<u8>>,
) -> Result<Option<EffectFactVerificationEvidence>, EffectFactOutboxError> {
    let Some(input_id) = input_id else {
        if input_fingerprint.is_some()
            || disposition.is_some()
            || output_integrity.is_some()
            || output_fingerprint.is_some()
        {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.verification",
            ));
        }
        return Ok(None);
    };
    let input_fingerprint: [u8; DIGEST_BYTES] = input_fingerprint
        .ok_or(EffectFactOutboxError::CorruptRecord(
            "effect_fact.verification_input_fingerprint",
        ))?
        .try_into()
        .map_err(|_| {
            EffectFactOutboxError::CorruptRecord("effect_fact.verification_input_fingerprint")
        })?;
    let disposition = match disposition.ok_or(EffectFactOutboxError::CorruptRecord(
        "effect_fact.verification_disposition",
    ))? {
        0 => VerificationRunDisposition::Accepted,
        1 => VerificationRunDisposition::Rejected,
        2 => VerificationRunDisposition::Incomplete,
        3 => VerificationRunDisposition::RecoveryRequired,
        _ => {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.verification_disposition",
            ));
        }
    };
    let output_integrity = output_integrity
        .map(|v| match v {
            0 => Ok(VerificationOutputIntegrity::Complete),
            1 => Ok(VerificationOutputIntegrity::Gapped),
            2 => Ok(VerificationOutputIntegrity::Truncated),
            3 => Ok(VerificationOutputIntegrity::GappedAndTruncated),
            _ => Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.verification_output_integrity",
            )),
        })
        .transpose()?;
    let output_fingerprint = output_fingerprint
        .map(|v| {
            let bytes: [u8; DIGEST_BYTES] = v.try_into().map_err(|_| {
                EffectFactOutboxError::CorruptRecord("effect_fact.verification_output_fingerprint")
            })?;
            Ok::<_, EffectFactOutboxError>(VerificationOutputFingerprint::from_bytes(bytes))
        })
        .transpose()?;
    if (disposition != VerificationRunDisposition::RecoveryRequired
        && (output_integrity.is_none() || output_fingerprint.is_none()))
        || (output_integrity.is_some() != output_fingerprint.is_some())
    {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.verification",
        ));
    }
    Ok(Some(EffectFactVerificationEvidence::from_persisted_parts(
        VerificationInputId::from_uuid(decode_uuid(
            &input_id,
            "effect_fact.verification_input_id",
        )?),
        VerificationInputFingerprint::from_bytes(input_fingerprint),
        disposition,
        output_integrity,
        output_fingerprint,
    )))
}

#[allow(
    clippy::too_many_lines,
    reason = "Direct columnar decode of legacy v40..=v77 change_set outbox rows."
)]
fn load_legacy_change_set_terminal(
    connection: &Connection,
    sequence: i64,
    header_workspace_id: WorkspaceId,
) -> Result<ChangeSetTerminalEffectFact, EffectFactOutboxError> {
    let has_producer: bool = {
        let mut stmt = connection.prepare("PRAGMA table_info(effect_fact_outbox_change_set)")?;
        let mut rows = stmt.query([])?;
        let mut found = false;
        while let Some(row) = rows.next()? {
            if row.get::<_, String>(1)? == "producer_agent_id" {
                found = true;
                break;
            }
        }
        found
    };
    let query = if has_producer {
        "SELECT substr(change_set_id,1,17),substr(workspace_id,1,17),substr(activity_id,1,17),change_set_revision,change_set_state,failure_code,substr(diff_id,1,17),diff_state,diff_revision,workspace_revision,substr(runtime_instance_id,1,17),activity_lease_revision,observed_at_ms,substr(producer_agent_id,1,17),substr(producer_session_id,1,17) FROM effect_fact_outbox_change_set WHERE outbox_sequence=?1"
    } else {
        "SELECT substr(change_set_id,1,17),substr(workspace_id,1,17),substr(activity_id,1,17),change_set_revision,change_set_state,failure_code,substr(diff_id,1,17),diff_state,diff_revision,workspace_revision,substr(runtime_instance_id,1,17),activity_lease_revision,observed_at_ms,NULL,NULL FROM effect_fact_outbox_change_set WHERE outbox_sequence=?1"
    };
    let raw = connection.query_row(query, params![sequence], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, Option<String>>(5)?,
            row.get::<_, Vec<u8>>(6)?,
            row.get::<_, String>(7)?,
            row.get::<_, i64>(8)?,
            row.get::<_, i64>(9)?,
            row.get::<_, Option<Vec<u8>>>(10)?,
            row.get::<_, Option<i64>>(11)?,
            row.get::<_, i64>(12)?,
            row.get::<_, Option<Vec<u8>>>(13)?,
            row.get::<_, Option<Vec<u8>>>(14)?,
        ))
    })?;
    let workspace_id = WorkspaceId::from_uuid(decode_uuid(&raw.1, "effect_fact.workspace_id")?);
    if workspace_id != header_workspace_id {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.workspace_id",
        ));
    }
    let state = match raw.4 {
        1 => ChangeSetState::Applied,
        2 => ChangeSetState::Failed,
        _ => {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.change_set_state",
            ));
        }
    };
    let failure_code = match raw.5.as_deref() {
        None if state == ChangeSetState::Applied => None,
        Some("InvalidPath") if state == ChangeSetState::Failed => {
            Some(FileMutationFailureCode::InvalidPath)
        }
        Some("ProtectedPath") if state == ChangeSetState::Failed => {
            Some(FileMutationFailureCode::ProtectedPath)
        }
        Some("PathConflict") if state == ChangeSetState::Failed => {
            Some(FileMutationFailureCode::PathConflict)
        }
        Some("StaleWrite") if state == ChangeSetState::Failed => {
            Some(FileMutationFailureCode::StaleWrite)
        }
        Some("CapacityExceeded") if state == ChangeSetState::Failed => {
            Some(FileMutationFailureCode::CapacityExceeded)
        }
        Some("IoFailure") if state == ChangeSetState::Failed => {
            Some(FileMutationFailureCode::IoFailure)
        }
        _ => {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.failure_code",
            ));
        }
    };
    let diff_state = match raw.7.as_str() {
        "Ready" => DiffEvidenceState::Ready,
        "SummaryOnly" => DiffEvidenceState::SummaryOnly,
        "Abandoned" => DiffEvidenceState::Abandoned,
        _ => {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.diff_state",
            ));
        }
    };
    Ok(ChangeSetTerminalEffectFact::from_persisted_parts(
        ChangeSetId::from_uuid(decode_uuid(&raw.0, "effect_fact.change_set_id")?),
        workspace_id,
        WorkspaceRevision::new(raw.9)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.workspace_revision"))?,
        ActivityId::from_uuid(decode_uuid(&raw.2, "effect_fact.activity_id")?),
        raw.10
            .map(|v| {
                decode_uuid(&v, "effect_fact.runtime_instance_id").map(RuntimeInstanceId::from_uuid)
            })
            .transpose()?
            .ok_or(EffectFactOutboxError::CorruptRecord(
                "effect_fact.runtime_instance_id",
            ))?,
        raw.11
            .map(ActivityLeaseRevision::new)
            .transpose()
            .map_err(|_| {
                EffectFactOutboxError::CorruptRecord("effect_fact.activity_lease_revision")
            })?
            .ok_or(EffectFactOutboxError::CorruptRecord(
                "effect_fact.activity_lease_revision",
            ))?,
        ChangeSetRevision::new(raw.3)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.change_set_revision"))?,
        state,
        failure_code,
        DiffId::from_uuid(decode_uuid(&raw.6, "effect_fact.diff_id")?),
        diff_state,
        DiffRevision::new(raw.8)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.diff_revision"))?,
        TimestampMillis::new(raw.12)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.observed_at"))?,
        raw.13
            .map(|v| {
                decode_uuid(&v, "effect_fact.producer_agent_id").map(AgentInstanceId::from_uuid)
            })
            .transpose()?,
        raw.14
            .map(|v| {
                decode_uuid(&v, "effect_fact.producer_session_id").map(AgentSessionId::from_uuid)
            })
            .transpose()?,
    ))
}

fn load_legacy_assignment_offered(
    connection: &Connection,
    sequence: i64,
    header_workspace_id: WorkspaceId,
) -> Result<AssignmentOfferedEffectFact, EffectFactOutboxError> {
    let raw = connection.query_row(
        "SELECT substr(assignment_id,1,17),substr(workspace_id,1,17),substr(activity_id,1,17),substr(goal_id,1,17),substr(node_id,1,17),substr(target_agent_id,1,17),substr(target_session_id,1,17),credit_budget,offered_at_ms FROM effect_fact_outbox_assignment_offered WHERE outbox_sequence=?1",
        params![sequence],
        |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?, row.get::<_, Vec<u8>>(4)?, row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Option<Vec<u8>>>(6)?, row.get::<_, Option<i64>>(7)?,
                row.get::<_, i64>(8)?,
            ))
        },
    )?;
    let workspace_id = WorkspaceId::from_uuid(decode_uuid(&raw.1, "effect_fact.workspace_id")?);
    if workspace_id != header_workspace_id {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.workspace_id",
        ));
    }
    Ok(AssignmentOfferedEffectFact::from_persisted_parts(
        AgentAssignmentId::from_uuid(decode_uuid(&raw.0, "effect_fact.assignment_id")?),
        workspace_id,
        ActivityId::from_uuid(decode_uuid(&raw.2, "effect_fact.activity_id")?),
        GoalId::from_uuid(decode_uuid(&raw.3, "effect_fact.goal_id")?),
        DagNodeId::from_uuid(decode_uuid(&raw.4, "effect_fact.node_id")?),
        AgentInstanceId::from_uuid(decode_uuid(&raw.5, "effect_fact.target_agent_id")?),
        raw.6
            .map(|v| {
                decode_uuid(&v, "effect_fact.target_session_id").map(AgentSessionId::from_uuid)
            })
            .transpose()?,
        raw.7
            .map(WorkCreditBudget::try_from_i64)
            .transpose()
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.credit_budget"))?,
        TimestampMillis::new(raw.8)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.offered_at"))?,
    ))
}

fn load_legacy_assignment_reviewed(
    connection: &Connection,
    sequence: i64,
    header_workspace_id: WorkspaceId,
) -> Result<AssignmentReviewedEffectFact, EffectFactOutboxError> {
    let raw = connection.query_row(
        "SELECT substr(assignment_id,1,17),substr(workspace_id,1,17),substr(activity_id,1,17),substr(goal_id,1,17),substr(node_id,1,17),substr(target_agent_id,1,17),substr(target_session_id,1,17),outcome,credit_budget,substr(reviewer_agent_id,1,17),substr(reviewer_session_id,1,17),substr(result_digest,1,33),observed_at_ms FROM effect_fact_outbox_assignment_review WHERE outbox_sequence=?1",
        params![sequence],
        |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?, row.get::<_, Vec<u8>>(4)?, row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Option<Vec<u8>>>(6)?, row.get::<_, String>(7)?,
                row.get::<_, Option<i64>>(8)?, row.get::<_, Vec<u8>>(9)?,
                row.get::<_, Option<Vec<u8>>>(10)?, row.get::<_, Option<Vec<u8>>>(11)?,
                row.get::<_, i64>(12)?,
            ))
        },
    )?;
    let workspace_id = WorkspaceId::from_uuid(decode_uuid(&raw.1, "effect_fact.workspace_id")?);
    if workspace_id != header_workspace_id {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.workspace_id",
        ));
    }
    let outcome = match raw.7.as_str() {
        "Accepted" => AssignmentReviewedOutcome::Accepted,
        "Rejected" => AssignmentReviewedOutcome::Rejected,
        _ => {
            return Err(EffectFactOutboxError::CorruptRecord(
                "effect_fact.assignment_review_outcome",
            ));
        }
    };
    let result_digest = raw
        .11
        .map(|v| {
            let bytes: [u8; DIGEST_BYTES] = v
                .try_into()
                .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.result_digest"))?;
            Ok::<_, EffectFactOutboxError>(bytes)
        })
        .transpose()?;
    Ok(AssignmentReviewedEffectFact::from_persisted_parts(
        AgentAssignmentId::from_uuid(decode_uuid(&raw.0, "effect_fact.assignment_id")?),
        workspace_id,
        ActivityId::from_uuid(decode_uuid(&raw.2, "effect_fact.activity_id")?),
        GoalId::from_uuid(decode_uuid(&raw.3, "effect_fact.goal_id")?),
        DagNodeId::from_uuid(decode_uuid(&raw.4, "effect_fact.node_id")?),
        AgentInstanceId::from_uuid(decode_uuid(&raw.5, "effect_fact.target_agent_id")?),
        raw.6
            .map(|v| {
                decode_uuid(&v, "effect_fact.target_session_id").map(AgentSessionId::from_uuid)
            })
            .transpose()?,
        outcome,
        raw.8
            .map(WorkCreditBudget::try_from_i64)
            .transpose()
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.credit_budget"))?,
        AgentInstanceId::from_uuid(decode_uuid(&raw.9, "effect_fact.reviewer_agent_id")?),
        raw.10
            .map(|v| {
                decode_uuid(&v, "effect_fact.reviewer_session_id").map(AgentSessionId::from_uuid)
            })
            .transpose()?,
        result_digest,
        TimestampMillis::new(raw.12)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.observed_at"))?,
    ))
}

type LoadedAssignmentSubmitted = (
    AssignmentSubmittedEffectFact,
    Option<Box<[AssignmentSubmittedSourceRef]>>,
);

#[allow(
    clippy::too_many_lines,
    reason = "Direct columnar decode of legacy v40..=v77 assignment_submitted rows and source refs."
)]
fn load_legacy_assignment_submitted(
    connection: &Connection,
    sequence: i64,
    migration_id: Uuid,
    destination_id: Uuid,
    workspace_id: WorkspaceId,
) -> Result<LoadedAssignmentSubmitted, EffectFactOutboxError> {
    let has_source_refs_col: bool = {
        let mut stmt =
            connection.prepare("PRAGMA table_info(effect_fact_outbox_assignment_submitted)")?;
        let mut rows = stmt.query([])?;
        let mut found = false;
        while let Some(row) = rows.next()? {
            if row.get::<_, String>(1)? == "source_refs_recorded" {
                found = true;
                break;
            }
        }
        found
    };
    let query = if has_source_refs_col {
        "SELECT substr(assignment_id,1,17),substr(workspace_id,1,17),substr(activity_id,1,17),substr(goal_id,1,17),substr(node_id,1,17),substr(target_agent_id,1,17),substr(target_session_id,1,17),source_count,substr(source_digests,1,33),substr(source_kinds,1,33),substr(result_digest,1,33),submitted_at_ms,source_refs_recorded,substr(migration_id,1,17),substr(destination_id,1,17) FROM effect_fact_outbox_assignment_submitted WHERE outbox_sequence=?1"
    } else {
        "SELECT substr(assignment_id,1,17),substr(workspace_id,1,17),substr(activity_id,1,17),substr(goal_id,1,17),substr(node_id,1,17),substr(target_agent_id,1,17),substr(target_session_id,1,17),source_count,substr(source_digests,1,33),substr(source_kinds,1,33),substr(result_digest,1,33),submitted_at_ms,0,substr(migration_id,1,17),substr(destination_id,1,17) FROM effect_fact_outbox_assignment_submitted WHERE outbox_sequence=?1"
    };
    let raw = connection.query_row(query, params![sequence], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Vec<u8>>(3)?,
            row.get::<_, Vec<u8>>(4)?,
            row.get::<_, Vec<u8>>(5)?,
            row.get::<_, Option<Vec<u8>>>(6)?,
            row.get::<_, i64>(7)?,
            row.get::<_, Option<Vec<u8>>>(8)?,
            row.get::<_, Option<Vec<u8>>>(9)?,
            row.get::<_, Option<Vec<u8>>>(10)?,
            row.get::<_, i64>(11)?,
            row.get::<_, i64>(12)?,
            row.get::<_, Vec<u8>>(13)?,
            row.get::<_, Vec<u8>>(14)?,
        ))
    })?;
    if decode_uuid(&raw.1, "effect_fact.workspace_id")? != workspace_id.into_uuid()
        || decode_uuid(&raw.13, "effect_fact.migration_id")? != migration_id
        || decode_uuid(&raw.14, "effect_fact.destination_id")? != destination_id
    {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.submission_scope",
        ));
    }
    let result_digest = raw
        .10
        .map(|v| {
            let bytes: [u8; DIGEST_BYTES] = v
                .try_into()
                .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.result_digest"))?;
            Ok::<_, EffectFactOutboxError>(bytes)
        })
        .transpose()?;
    let fact = AssignmentSubmittedEffectFact::from_persisted_parts(
        AgentAssignmentId::from_uuid(decode_uuid(&raw.0, "effect_fact.assignment_id")?),
        workspace_id,
        ActivityId::from_uuid(decode_uuid(&raw.2, "effect_fact.activity_id")?),
        GoalId::from_uuid(decode_uuid(&raw.3, "effect_fact.goal_id")?),
        DagNodeId::from_uuid(decode_uuid(&raw.4, "effect_fact.node_id")?),
        AgentInstanceId::from_uuid(decode_uuid(&raw.5, "effect_fact.target_agent_id")?),
        raw.6
            .map(|v| {
                decode_uuid(&v, "effect_fact.target_session_id").map(AgentSessionId::from_uuid)
            })
            .transpose()?,
        SubmissionSources::decode(raw.7, raw.9.as_deref(), raw.8.as_deref())?,
        result_digest,
        TimestampMillis::new(raw.11)
            .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.submitted_at"))?,
    );
    let source_refs = if raw.12 == 0 {
        None
    } else if raw.12 == 1
        && table_exists(
            connection,
            "effect_fact_outbox_assignment_submitted_source_ref",
        )?
    {
        let mut stmt = connection.prepare(
            "SELECT ordinal, evidence_kind, substr(evidence_id,1,17)
             FROM effect_fact_outbox_assignment_submitted_source_ref
             WHERE outbox_sequence=?1 ORDER BY ordinal ASC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(
                params![
                    sequence,
                    i64::try_from(MAX_AGENT_ASSIGNMENT_SOURCES + 1).unwrap_or(i64::MAX)
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let mut refs = Vec::with_capacity(rows.len());
        for (ordinal, kind, evidence_id) in rows {
            let ordinal = u8::try_from(ordinal).map_err(|_| {
                EffectFactOutboxError::CorruptRecord("effect_fact.source_ref.ordinal")
            })?;
            let id = decode_uuid(&evidence_id, "effect_fact.source_ref.id")?;
            let evidence = match kind {
                0 => GoalEvidenceRef::ChangeSet(ChangeSetId::from_uuid(id)),
                1 => GoalEvidenceRef::Execution(ExecutionId::from_uuid(id)),
                2 => GoalEvidenceRef::Approval(ApprovalRequestId::from_uuid(id)),
                3 => GoalEvidenceRef::Checkpoint(CheckpointId::from_uuid(id)),
                _ => {
                    return Err(EffectFactOutboxError::CorruptRecord(
                        "effect_fact.source_ref.kind",
                    ));
                }
            };
            refs.push(
                AssignmentSubmittedSourceRef::new(ordinal, evidence).map_err(|_| {
                    EffectFactOutboxError::CorruptRecord("effect_fact.source_ref.ordinal")
                })?,
            );
        }
        validate_source_refs_for_fact(&fact, &refs)?;
        Some(refs.into_boxed_slice())
    } else {
        return Err(EffectFactOutboxError::CorruptRecord(
            "effect_fact.source_refs_recorded",
        ));
    };
    Ok((fact, source_refs))
}

struct LegacySidecarEnvelope {
    expected_len: usize,
    magic: [u8; 8],
    expected_sequence: i64,
    expected_migration_id: Uuid,
    expected_destination_id: Uuid,
    expected_workspace_id: WorkspaceId,
    checksum_err: &'static str,
    magic_err: &'static str,
    envelope_err: &'static str,
}

fn verify_legacy_sidecar_envelope<'a>(
    bytes: &'a [u8],
    spec: &LegacySidecarEnvelope,
) -> Result<SliceReader<'a>, EffectFactOutboxError> {
    if bytes.len() != spec.expected_len {
        return Err(EffectFactOutboxError::CorruptRecord(spec.envelope_err));
    }
    let body_len = spec.expected_len - DIGEST_BYTES;
    let body = &bytes[..body_len];
    let stored = &bytes[body_len..];
    let computed: [u8; DIGEST_BYTES] = Sha256::digest(body).into();
    if stored != computed.as_slice() {
        return Err(EffectFactOutboxError::CorruptRecord(spec.checksum_err));
    }
    let mut reader = SliceReader::new(body);
    let actual_magic = reader.read_exact::<8>(spec.magic_err)?;
    if actual_magic != spec.magic {
        return Err(EffectFactOutboxError::CorruptRecord(spec.magic_err));
    }
    let sequence = reader.read_i64(spec.envelope_err)?;
    let migration_id = reader.read_uuid(spec.envelope_err)?;
    let destination_id = reader.read_uuid(spec.envelope_err)?;
    let workspace_id = WorkspaceId::from_uuid(reader.read_uuid(spec.envelope_err)?);
    if sequence != spec.expected_sequence
        || migration_id != spec.expected_migration_id
        || destination_id != spec.expected_destination_id
        || workspace_id != spec.expected_workspace_id
    {
        return Err(EffectFactOutboxError::CorruptRecord(spec.envelope_err));
    }
    Ok(reader)
}

fn read_fixed_optional_uuid(
    reader: &mut SliceReader<'_>,
    flag_field: &'static str,
    value_field: &'static str,
) -> Result<Option<Uuid>, EffectFactOutboxError> {
    let flag = reader.read_u8(flag_field)?;
    let bytes = reader.read_exact::<UUID_BYTES>(value_field)?;
    match flag {
        0 => {
            if bytes != [0_u8; UUID_BYTES] {
                return Err(EffectFactOutboxError::CorruptRecord(value_field));
            }
            Ok(None)
        }
        1 => {
            let uuid = Uuid::from_bytes(bytes);
            if uuid.is_nil() {
                return Err(EffectFactOutboxError::CorruptRecord(value_field));
            }
            Ok(Some(uuid))
        }
        _ => Err(EffectFactOutboxError::CorruptRecord(flag_field)),
    }
}

fn decode_legacy_dag_settled_sidecar(
    bytes: &[u8],
    expected_sequence: i64,
    expected_migration_id: Uuid,
    expected_destination_id: Uuid,
    expected_workspace_id: WorkspaceId,
) -> Result<DagSettledEffectFact, EffectFactOutboxError> {
    let mut reader = verify_legacy_sidecar_envelope(
        bytes,
        &LegacySidecarEnvelope {
            expected_len: DAG_SETTLED_RECORD_LEN,
            magic: DAG_SETTLED_MAGIC,
            expected_sequence,
            expected_migration_id,
            expected_destination_id,
            expected_workspace_id,
            checksum_err: "effect_fact.dag_settled_checksum",
            magic_err: "effect_fact.dag_settled_magic",
            envelope_err: "effect_fact.dag_settled_envelope",
        },
    )?;
    let settlement_id = reader.read_uuid("effect_fact.settlement_id")?;
    let activity_id = ActivityId::from_uuid(reader.read_uuid("effect_fact.activity_id")?);
    let goal_id = GoalId::from_uuid(reader.read_uuid("effect_fact.goal_id")?);
    let goal_revision = GoalRevision::new(reader.read_i64("effect_fact.goal_revision")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.goal_revision"))?;
    let dag_revision = DagRevisionNumber::new(reader.read_i64("effect_fact.dag_revision")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.dag_revision"))?;
    let settled_file_count = reader.read_u64("effect_fact.settled_file_count")?;
    let settled_tree_digest = reader.read_digest("effect_fact.settled_tree_digest")?;
    let coordinator_agent_id =
        AgentInstanceId::from_uuid(reader.read_uuid("effect_fact.coordinator_agent_id")?);
    let coordinator_session_id = read_fixed_optional_uuid(
        &mut reader,
        "effect_fact.coordinator_session_flag",
        "effect_fact.coordinator_session_id",
    )?
    .map(AgentSessionId::from_uuid);
    let settled_at = TimestampMillis::new(reader.read_i64("effect_fact.settled_at")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.settled_at"))?;
    reader.ensure_exhausted("effect_fact.dag_settled_trailing_bytes")?;
    Ok(DagSettledEffectFact::from_parts(
        DagSettledEffectFactParts {
            settlement_id,
            workspace_id: expected_workspace_id,
            activity_id,
            goal_id,
            goal_revision,
            dag_revision,
            settled_file_count,
            settled_tree_digest,
            coordinator_agent_id,
            coordinator_session_id,
            settled_at,
        },
    )?)
}

fn decode_legacy_dag_run_settled_sidecar(
    bytes: &[u8],
    expected_sequence: i64,
    expected_migration_id: Uuid,
    expected_destination_id: Uuid,
    expected_workspace_id: WorkspaceId,
) -> Result<DagRunSettledEffectFact, EffectFactOutboxError> {
    let mut reader = verify_legacy_sidecar_envelope(
        bytes,
        &LegacySidecarEnvelope {
            expected_len: DAG_RUN_SETTLED_RECORD_LEN,
            magic: DAG_RUN_SETTLED_MAGIC,
            expected_sequence,
            expected_migration_id,
            expected_destination_id,
            expected_workspace_id,
            checksum_err: "effect_fact.dag_run_settled_checksum",
            magic_err: "effect_fact.dag_run_settled_magic",
            envelope_err: "effect_fact.dag_run_settled_envelope",
        },
    )?;
    let settlement_id = reader.read_uuid("effect_fact.dag_run_settlement_id")?;
    let activity_id = read_fixed_optional_uuid(
        &mut reader,
        "effect_fact.activity_flag",
        "effect_fact.activity_id",
    )?
    .map(ActivityId::from_uuid);
    let dag_run_id = DagRunId::from_uuid(reader.read_uuid("effect_fact.dag_run_id")?);
    let settled_file_count = reader.read_u64("effect_fact.settled_file_count")?;
    let settled_tree_digest = reader.read_digest("effect_fact.settled_tree_digest")?;
    let converged_diff_digest = reader.read_digest("effect_fact.converged_diff_digest")?;
    let coordinator_agent_id =
        AgentInstanceId::from_uuid(reader.read_uuid("effect_fact.coordinator_agent_id")?);
    let coordinator_session_id = read_fixed_optional_uuid(
        &mut reader,
        "effect_fact.coordinator_session_flag",
        "effect_fact.coordinator_session_id",
    )?
    .map(AgentSessionId::from_uuid);
    let settled_at = TimestampMillis::new(reader.read_i64("effect_fact.settled_at")?)
        .map_err(|_| EffectFactOutboxError::CorruptRecord("effect_fact.settled_at"))?;
    reader.ensure_exhausted("effect_fact.dag_run_settled_trailing_bytes")?;
    Ok(DagRunSettledEffectFact::from_parts(
        DagRunSettledEffectFactParts {
            settlement_id,
            workspace_id: expected_workspace_id,
            activity_id,
            dag_run_id,
            settled_file_count,
            settled_tree_digest,
            converged_diff_digest,
            coordinator_agent_id,
            coordinator_session_id,
            settled_at,
        },
    )?)
}
