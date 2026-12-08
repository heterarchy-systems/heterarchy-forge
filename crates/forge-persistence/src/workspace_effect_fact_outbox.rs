//! Durable source-of-truth effect facts exported after Agent operations delegation.
//!
//! Schema v78 consolidates all effect fact kinds (`0..=6`) into a single
//! transactional SQLite table `effect_fact_outbox_entries` with a checksummed
//! typed binary `payload` BLOB and `UNIQUE(fact_kind, entity_id)` idempotency
//! fence, eliminating all per-kind child tables and `.fact` binary sidecars.

use forge_domain::{
    ActivityId, ExecutionId, ExecutionRevision, ExecutionState, RegisteredAgentAssignment,
    RegisteredExecution, TimestampMillis, VerificationRun, WorkspaceId,
};
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;
use uuid::Uuid;

mod assignment_submitted;
pub(crate) mod codec;
mod dag_settled;
pub(crate) mod legacy_migration;

pub(crate) use assignment_submitted::append_assignment_submitted;
pub use assignment_submitted::{
    AssignmentSourceRefError, AssignmentSubmittedEffectFact, AssignmentSubmittedSourceRef,
};
pub(crate) use dag_settled::append_dag_settled;
pub use dag_settled::{DagSettledEffectFact, DagSettledEffectFactParts};
pub(crate) use legacy_migration::{
    PreloadedLegacySidecars, migrate_to_v78, preload_legacy_settled_sidecars,
};

pub(crate) const MAX_PAGE_SIZE: u32 = 64;
const MAX_SCHEMA_SQL_BYTES: i64 = 16 * 1024;
pub(crate) const UUID_BYTES: usize = 16;
pub(crate) const DIGEST_BYTES: usize = 32;
pub(crate) const EXECUTION_TERMINAL_KIND: i64 = 0;
pub(crate) const CHANGE_SET_TERMINAL_KIND: i64 = 1;
pub(crate) const ASSIGNMENT_REVIEWED_KIND: i64 = 2;
pub(crate) const ASSIGNMENT_OFFERED_KIND: i64 = 3;
pub(crate) const ASSIGNMENT_SUBMITTED_KIND: i64 = 4;
pub use forge_wire::DAG_SETTLED_KIND;

pub(crate) const ENTRIES_SQL: &str = "CREATE TABLE effect_fact_outbox_entries (sequence INTEGER PRIMARY KEY NOT NULL CHECK(sequence >= 1), migration_id BLOB NOT NULL CHECK(length(migration_id) = 16 AND migration_id != zeroblob(16)), destination_id BLOB NOT NULL CHECK(length(destination_id) = 16 AND destination_id != zeroblob(16)), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16 AND workspace_id != zeroblob(16)), fact_kind INTEGER NOT NULL CHECK(fact_kind BETWEEN 0 AND 6), entity_id BLOB NOT NULL CHECK(length(entity_id) = 16 AND entity_id != zeroblob(16)), payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 16384), UNIQUE(fact_kind, entity_id))";
pub(crate) const WORKSPACE_SEQUENCE_INDEX_SQL: &str = "CREATE INDEX effect_fact_outbox_workspace_sequence_idx ON effect_fact_outbox_entries(workspace_id, sequence ASC)";

const OBJECTS: [(&str, &str, &str); 2] = [
    ("table", "effect_fact_outbox_entries", ENTRIES_SQL),
    (
        "index",
        "effect_fact_outbox_workspace_sequence_idx",
        WORKSPACE_SEQUENCE_INDEX_SQL,
    ),
];

const SCHEMA_OBJECTS: [(&str, &str); 2] = [
    ("table", "effect_fact_outbox_entries"),
    ("index", "effect_fact_outbox_workspace_sequence_idx"),
];

pub use forge_wire::{
    AssignmentOfferedEffectFact, AssignmentReviewedEffectFact, AssignmentReviewedOutcome,
    ChangeSetTerminalEffectFact, EffectFact, EffectFactOutboxEntry, EffectFactVerificationEvidence,
    ExecutionTerminalEffectFact,
};

impl From<forge_wire::EffectFactValidationError> for EffectFactOutboxError {
    fn from(value: forge_wire::EffectFactValidationError) -> Self {
        match value {
            forge_wire::EffectFactValidationError::CorruptRecord(field) => {
                Self::CorruptRecord(field)
            }
            forge_wire::EffectFactValidationError::ExecutionNotTerminal => {
                Self::ExecutionNotTerminal
            }
            forge_wire::EffectFactValidationError::VerificationIdentityConflict => {
                Self::VerificationIdentityConflict
            }
            forge_wire::EffectFactValidationError::VerificationNotTerminal => {
                Self::VerificationNotTerminal
            }
            forge_wire::EffectFactValidationError::AssignmentNotReviewed => {
                Self::AssignmentNotReviewed
            }
            forge_wire::EffectFactValidationError::AssignmentNotOffered => {
                Self::AssignmentNotOffered
            }
            forge_wire::EffectFactValidationError::AssignmentNotSubmitted => {
                Self::AssignmentNotSubmitted
            }
            forge_wire::EffectFactValidationError::ContinuationAdmissionFactRequired => {
                Self::ContinuationAdmissionFactRequired
            }
        }
    }
}

/// Canonical schema objects for the single-table v78 effect-fact outbox.
pub(crate) const fn schema_objects() -> [(&'static str, &'static str); 2] {
    SCHEMA_OBJECTS
}

pub(crate) fn create_schema(connection: &Connection) -> Result<(), EffectFactOutboxError> {
    connection.execute_batch(ENTRIES_SQL)?;
    connection.execute_batch(WORKSPACE_SEQUENCE_INDEX_SQL)?;
    Ok(())
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), EffectFactOutboxError> {
    for &(kind, name, expected_sql) in &OBJECTS {
        let length: Option<i64> = connection
            .query_row(
                "SELECT length(CAST(sql AS BLOB)) FROM sqlite_schema WHERE type=?1 AND name=?2",
                params![kind, name],
                |row| row.get(0),
            )
            .optional()?;
        let Some(length) = length else {
            return Err(EffectFactOutboxError::DamagedSchema(name));
        };
        if !(0..=MAX_SCHEMA_SQL_BYTES).contains(&length) {
            return Err(EffectFactOutboxError::SchemaSqlTooLarge {
                object: name,
                actual: length,
                maximum: MAX_SCHEMA_SQL_BYTES,
            });
        }
        let actual: String = connection.query_row(
            "SELECT substr(sql,1,?3) FROM sqlite_schema WHERE type=?1 AND name=?2",
            params![kind, name, MAX_SCHEMA_SQL_BYTES],
            |row| row.get(0),
        )?;
        if normalize_sql(&actual) != normalize_sql(expected_sql) {
            return Err(EffectFactOutboxError::DamagedSchema(name));
        }
    }
    Ok(())
}

fn append_unique_entry(
    connection: &Connection,
    workspace_id: WorkspaceId,
    fact: EffectFact,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let Some(delegation) = source_delegation(connection, workspace_id)? else {
        return Ok(());
    };
    let fact_kind = codec::fact_kind_for_fact(&fact);
    let entity_id = codec::entity_id_for_fact(&fact);
    if let Some((sequence, raw_migration, raw_destination, raw_workspace, payload)) = connection
        .query_row(
            "SELECT sequence, substr(migration_id,1,17), substr(destination_id,1,17), substr(workspace_id,1,17), payload FROM effect_fact_outbox_entries WHERE fact_kind=?1 AND entity_id=?2",
            params![fact_kind, entity_id.as_bytes()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?
    {
        let existing = decode_entry_row(
            sequence,
            &raw_migration,
            &raw_destination,
            &raw_workspace,
            fact_kind,
            entity_id.as_bytes(),
            &payload,
        )?;
        let expected = EffectFactOutboxEntry::from_persisted_parts(
            decode_sequence(sequence)?,
            delegation.migration_id(),
            delegation.destination_id(),
            delegation.workspace_id(),
            fact,
            None,
        );
        return if existing == expected {
            Ok(())
        } else {
            Err(EffectFactOutboxError::ReplayConflict)
        };
    }

    let payload = codec::encode_payload(&fact, None)?;
    connection.execute(
        "INSERT INTO effect_fact_outbox_entries(migration_id,destination_id,workspace_id,fact_kind,entity_id,payload) VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            delegation.migration_id().as_bytes(),
            delegation.destination_id().as_bytes(),
            delegation.workspace_id().into_uuid().as_bytes(),
            fact_kind,
            entity_id.as_bytes(),
            payload.as_slice(),
        ],
    )?;
    Ok(())
}

pub(crate) fn append_execution_terminal(
    connection: &Connection,
    execution: &RegisteredExecution,
    verification: Option<&VerificationRun>,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let Some(fact) = ExecutionTerminalEffectFact::from_execution(execution, verification)? else {
        return Ok(());
    };
    append_unique_entry(
        connection,
        execution.workspace_id(),
        EffectFact::ExecutionTerminal(Box::new(fact)),
    )
}

pub(crate) fn execution_terminal_sequence(
    connection: &Connection,
    execution_id: ExecutionId,
    execution_revision: ExecutionRevision,
    observed_at: TimestampMillis,
) -> Result<Option<i64>, EffectFactOutboxError> {
    let Some((sequence, raw_migration, raw_destination, raw_workspace, payload)) = connection
        .query_row(
            "SELECT sequence, substr(migration_id,1,17), substr(destination_id,1,17), substr(workspace_id,1,17), payload \
             FROM effect_fact_outbox_entries WHERE fact_kind=?1 AND entity_id=?2",
            params![EXECUTION_TERMINAL_KIND, execution_id.into_uuid().as_bytes()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    let entry = decode_entry_row(
        sequence,
        &raw_migration,
        &raw_destination,
        &raw_workspace,
        EXECUTION_TERMINAL_KIND,
        execution_id.into_uuid().as_bytes(),
        &payload,
    )?;
    let EffectFact::ExecutionTerminal(fact) = entry.fact() else {
        return Err(EffectFactOutboxError::CorruptRecord("fact_kind"));
    };
    if fact.execution_id() == execution_id
        && fact.execution_revision() == execution_revision
        && fact.observed_at() == observed_at
    {
        Ok(Some(sequence))
    } else {
        Ok(None)
    }
}

pub(crate) fn has_execution_terminal_fact(
    connection: &Connection,
    sequence: i64,
    execution_id: ExecutionId,
    activity_id: ActivityId,
    execution_revision: ExecutionRevision,
    execution_state: ExecutionState,
    observed_at: TimestampMillis,
) -> Result<bool, EffectFactOutboxError> {
    let Some((raw_migration, raw_destination, raw_workspace, payload)) = connection
        .query_row(
            "SELECT substr(migration_id,1,17), substr(destination_id,1,17), substr(workspace_id,1,17), payload \
             FROM effect_fact_outbox_entries WHERE sequence=?1 AND fact_kind=?2 AND entity_id=?3",
            params![
                sequence,
                EXECUTION_TERMINAL_KIND,
                execution_id.into_uuid().as_bytes(),
            ],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(false);
    };
    let entry = decode_entry_row(
        sequence,
        &raw_migration,
        &raw_destination,
        &raw_workspace,
        EXECUTION_TERMINAL_KIND,
        execution_id.into_uuid().as_bytes(),
        &payload,
    )?;
    let EffectFact::ExecutionTerminal(fact) = entry.fact() else {
        return Err(EffectFactOutboxError::CorruptRecord("fact_kind"));
    };
    Ok(fact.execution_id() == execution_id
        && fact.activity_id() == activity_id
        && fact.execution_revision() == execution_revision
        && fact.state() == execution_state
        && fact.observed_at() == observed_at)
}

pub(crate) fn append_assignment_reviewed(
    connection: &Connection,
    assignment: &RegisteredAgentAssignment,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let fact = AssignmentReviewedEffectFact::from_assignment_review(assignment)?;
    append_unique_entry(
        connection,
        fact.workspace_id(),
        EffectFact::AssignmentReviewed(Box::new(fact)),
    )
}

pub(crate) fn append_assignment_offered(
    connection: &Connection,
    assignment: &RegisteredAgentAssignment,
) -> Result<(), EffectFactOutboxError> {
    if connection.is_autocommit() {
        return Err(EffectFactOutboxError::MissingTransaction);
    }
    let fact = AssignmentOfferedEffectFact::from_assignment_offer(assignment)?;
    append_unique_entry(
        connection,
        fact.workspace_id(),
        EffectFact::AssignmentOffered(Box::new(fact)),
    )
}

pub(crate) fn read(
    connection: &Connection,
    workspace_id: WorkspaceId,
    after: u64,
    limit: u32,
) -> Result<Vec<EffectFactOutboxEntry>, EffectFactOutboxError> {
    if limit == 0 || limit > MAX_PAGE_SIZE {
        return Err(EffectFactOutboxError::InvalidLimit { limit });
    }
    let after = i64::try_from(after).map_err(|_| EffectFactOutboxError::InvalidCursor)?;
    let mut statement = connection.prepare(
        "SELECT sequence, substr(migration_id,1,17), substr(destination_id,1,17), substr(workspace_id,1,17), fact_kind, substr(entity_id,1,17), payload FROM effect_fact_outbox_entries WHERE workspace_id=?1 AND sequence>?2 ORDER BY sequence ASC LIMIT ?3",
    )?;
    let mut rows = statement.query(params![
        workspace_id.into_uuid().as_bytes(),
        after,
        i64::from(limit)
    ])?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next()? {
        let sequence: i64 = row.get(0)?;
        let migration: Vec<u8> = row.get(1)?;
        let destination: Vec<u8> = row.get(2)?;
        let workspace: Vec<u8> = row.get(3)?;
        let fact_kind: i64 = row.get(4)?;
        let entity_id: Vec<u8> = row.get(5)?;
        let payload: Vec<u8> = row.get(6)?;
        entries.push(decode_entry_row(
            sequence,
            &migration,
            &destination,
            &workspace,
            fact_kind,
            &entity_id,
            &payload,
        )?);
    }
    Ok(entries)
}

fn decode_entry_row(
    sequence: i64,
    raw_migration: &[u8],
    raw_destination: &[u8],
    raw_workspace: &[u8],
    fact_kind: i64,
    raw_entity_id: &[u8],
    payload: &[u8],
) -> Result<EffectFactOutboxEntry, EffectFactOutboxError> {
    let migration_id = decode_uuid(raw_migration, "effect_fact.migration_id")?;
    let destination_id = decode_uuid(raw_destination, "effect_fact.destination_id")?;
    let workspace_id =
        WorkspaceId::from_uuid(decode_uuid(raw_workspace, "effect_fact.workspace_id")?);
    let entity_id = decode_uuid(raw_entity_id, "effect_fact.entity_id")?;
    let (fact, submitted_source_refs) =
        codec::decode_payload(payload, fact_kind, workspace_id, entity_id)?;
    Ok(EffectFactOutboxEntry::from_persisted_parts(
        decode_sequence(sequence)?,
        migration_id,
        destination_id,
        workspace_id,
        fact,
        submitted_source_refs,
    ))
}

pub(crate) fn source_delegation(
    connection: &Connection,
    workspace_id: WorkspaceId,
) -> Result<
    Option<crate::workspace_agent_delegation::AgentOperationsDelegation>,
    EffectFactOutboxError,
> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < crate::workspace_agent_delegation::AGENT_OPERATIONS_DELEGATION_SCHEMA_VERSION {
        return Ok(None);
    }
    crate::workspace_agent_delegation::get(connection, workspace_id).map_err(Into::into)
}

pub(crate) fn decode_sequence(sequence: i64) -> Result<u64, EffectFactOutboxError> {
    u64::try_from(sequence)
        .ok()
        .filter(|&seq| seq >= 1)
        .ok_or(EffectFactOutboxError::CorruptRecord("effect_fact.sequence"))
}

pub(crate) fn decode_uuid(
    bytes: &[u8],
    field: &'static str,
) -> Result<Uuid, EffectFactOutboxError> {
    if bytes.len() != UUID_BYTES {
        return Err(EffectFactOutboxError::CorruptRecord(field));
    }
    Uuid::from_slice(bytes).map_err(|_| EffectFactOutboxError::CorruptRecord(field))
}

fn normalize_sql(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

#[derive(Debug, Error)]
pub enum EffectFactOutboxError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Delegation(#[from] crate::workspace_agent_delegation::AgentOperationsDelegationError),
    #[error("effect fact append requires the caller-owned source transaction")]
    MissingTransaction,
    #[error("effect fact execution is not terminal")]
    ExecutionNotTerminal,
    #[error("effect fact change set is not terminal")]
    ChangeSetNotTerminal,
    #[error("effect fact assignment has no terminal review")]
    AssignmentNotReviewed,
    #[error("effect fact assignment is not an outstanding offer")]
    AssignmentNotOffered,
    #[error("cut continuation requires its own durable admission fact")]
    ContinuationAdmissionFactRequired,
    #[error("effect fact assignment has no durable submission snapshot")]
    AssignmentNotSubmitted,
    #[error("effect fact diff evidence is not terminal")]
    DiffNotTerminal,
    #[error("effect fact verification run is not terminal")]
    VerificationNotTerminal,
    #[error("effect fact verification identity does not match the terminal execution")]
    VerificationIdentityConflict,
    #[error("effect fact retry conflicts with the durable identity")]
    ReplayConflict,
    #[error("effect fact cursor exceeds SQLite range")]
    InvalidCursor,
    #[error("effect fact page limit {limit} is outside 1..={MAX_PAGE_SIZE}")]
    InvalidLimit { limit: u32 },
    #[error("effect fact schema object is damaged: {0}")]
    DamagedSchema(&'static str),
    #[error("effect fact schema object {object} is {actual} bytes; maximum is {maximum}")]
    SchemaSqlTooLarge {
        object: &'static str,
        actual: i64,
        maximum: i64,
    },
    #[error("effect fact record is corrupt: {0}")]
    CorruptRecord(&'static str),
}
