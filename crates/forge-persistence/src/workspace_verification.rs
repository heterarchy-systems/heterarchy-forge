//! Durable verification-input and verification-run evidence.
//!
//! The verification tables are deliberately kept in this adapter. The source
//! snapshot and the output auditor own their native effects; this module owns
//! the `SQLite` identity, replay, and requirement-link records which make those
//! effects attributable and restart-safe.

use crate::schema_sql::normalize_sql;

use forge_domain::{
    ExecutionId, FileByteCount, FileContentHash, GoalId, GoalRevision,
    ProjectCommandCatalogFingerprint, TimestampMillis, VerificationInputEvidence,
    VerificationInputFingerprint, VerificationInputId, VerificationInputPolicy,
    VerificationOutputFingerprint, VerificationOutputIntegrity, VerificationRequirementAssociation,
    VerificationRun, VerificationRunDisposition, VerificationRunState,
    VerificationRunTerminalStatus, WorkspaceId,
};

use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use thiserror::Error;

const MAX_VERIFICATION_INPUT_FILES_I64: i64 = 4_096;
const MAX_VERIFICATION_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const ID_BYTES: usize = 16;

/// Canonical SQL for the immutable verification-input identity.
pub(crate) const EXPECTED_VERIFICATION_INPUTS_TABLE_SQL: &str = "CREATE TABLE verification_inputs (input_id BLOB PRIMARY KEY NOT NULL CHECK(length(input_id) = 16), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), policy INTEGER NOT NULL CHECK(policy = 1), fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 32), file_count INTEGER NOT NULL CHECK(file_count BETWEEN 0 AND 4096), total_bytes INTEGER NOT NULL CHECK(total_bytes BETWEEN 0 AND 67108864), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), revision INTEGER NOT NULL CHECK(revision = 1))";

/// Canonical SQL for one verification execution and its output audit.
pub(crate) const EXPECTED_VERIFICATION_RUNS_TABLE_SQL: &str = "CREATE TABLE verification_runs (execution_id BLOB PRIMARY KEY NOT NULL REFERENCES executions(execution_id) CHECK(length(execution_id) = 16), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), input_id BLOB NOT NULL UNIQUE REFERENCES verification_inputs(input_id) CHECK(length(input_id) = 16), state INTEGER NOT NULL CHECK(state IN (0, 1, 2, 3, 4)), output_integrity INTEGER CHECK(output_integrity IS NULL OR output_integrity IN (0, 1, 2, 3)), output_fingerprint BLOB CHECK(output_fingerprint IS NULL OR length(output_fingerprint) = 32), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= created_at_ms), revision INTEGER NOT NULL CHECK(revision >= 1), CHECK((state = 0 AND output_integrity IS NULL AND output_fingerprint IS NULL) OR (state = 1 AND output_integrity = 0 AND output_fingerprint IS NOT NULL) OR (state = 2 AND output_integrity IS NOT NULL AND output_fingerprint IS NOT NULL) OR (state = 3 AND output_integrity IN (1, 2, 3) AND output_fingerprint IS NOT NULL) OR (state = 4 AND ((output_integrity IS NULL AND output_fingerprint IS NULL) OR (output_integrity IS NOT NULL AND output_fingerprint IS NOT NULL)))))";

/// Canonical SQL for the derived Goal requirement associations.
pub(crate) const EXPECTED_VERIFICATION_REQUIREMENT_LINKS_TABLE_SQL: &str = "CREATE TABLE verification_requirement_links (execution_id BLOB NOT NULL REFERENCES verification_runs(execution_id) CHECK(length(execution_id) = 16), goal_id BLOB NOT NULL REFERENCES goals(goal_id) CHECK(length(goal_id) = 16), goal_revision INTEGER NOT NULL CHECK(goal_revision >= 1), ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 0 AND 31), PRIMARY KEY(execution_id, goal_id, goal_revision, ordinal))";

pub(crate) const EXPECTED_VERIFICATION_REQUIREMENT_LINKS_GOAL_INDEX_SQL: &str = "CREATE INDEX verification_requirement_links_goal_idx ON verification_requirement_links(goal_id, goal_revision, ordinal, execution_id)";

const EXPECTED_VERIFICATION_INPUT_COLUMNS: [(&str, &str, i64, i64); 8] = [
    ("input_id", "BLOB", 1, 1),
    ("workspace_id", "BLOB", 1, 0),
    ("policy", "INTEGER", 1, 0),
    ("fingerprint", "BLOB", 1, 0),
    ("file_count", "INTEGER", 1, 0),
    ("total_bytes", "INTEGER", 1, 0),
    ("created_at_ms", "INTEGER", 1, 0),
    ("revision", "INTEGER", 1, 0),
];

const EXPECTED_VERIFICATION_RUN_COLUMNS: [(&str, &str, i64, i64); 9] = [
    ("execution_id", "BLOB", 1, 1),
    ("workspace_id", "BLOB", 1, 0),
    ("input_id", "BLOB", 1, 0),
    ("state", "INTEGER", 1, 0),
    ("output_integrity", "INTEGER", 0, 0),
    ("output_fingerprint", "BLOB", 0, 0),
    ("created_at_ms", "INTEGER", 1, 0),
    ("updated_at_ms", "INTEGER", 1, 0),
    ("revision", "INTEGER", 1, 0),
];

const EXPECTED_VERIFICATION_REQUIREMENT_LINK_COLUMNS: [(&str, &str, i64, i64); 4] = [
    ("execution_id", "BLOB", 1, 1),
    ("goal_id", "BLOB", 1, 2),
    ("goal_revision", "INTEGER", 1, 3),
    ("ordinal", "INTEGER", 1, 4),
];

/// Raw persistence representation of one immutable verification input.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawVerificationInput {
    input_id: VerificationInputId,
    workspace_id: WorkspaceId,
    policy: VerificationInputPolicy,
    fingerprint: VerificationInputFingerprint,
    file_count: u32,
    total_bytes: FileByteCount,
    created_at: TimestampMillis,
    revision: i64,
}

impl RawVerificationInput {
    pub(crate) const fn input_id(&self) -> VerificationInputId {
        self.input_id
    }

    pub(crate) const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    fn to_domain(self) -> Result<VerificationInputEvidence, VerificationStoreError> {
        VerificationInputEvidence::from_parts(
            self.input_id,
            self.fingerprint,
            self.policy,
            self.file_count,
            self.total_bytes,
        )
        .map_err(|_| VerificationStoreError::CorruptRecord("verification_inputs.evidence"))
    }
}

/// Raw persistence representation of one verification run.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawVerificationRun {
    execution_id: ExecutionId,
    workspace_id: WorkspaceId,
    input_id: VerificationInputId,
    catalog_fingerprint: Option<ProjectCommandCatalogFingerprint>,
    state: VerificationRunState,
    created_at: TimestampMillis,
    updated_at: TimestampMillis,
    revision: i64,
}

impl RawVerificationRun {
    pub(crate) const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    pub(crate) const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub(crate) const fn input_id(&self) -> VerificationInputId {
        self.input_id
    }

    pub(crate) const fn catalog_fingerprint(&self) -> Option<ProjectCommandCatalogFingerprint> {
        self.catalog_fingerprint
    }

    pub(crate) const fn state(&self) -> VerificationRunState {
        self.state
    }

    pub(crate) const fn created_at(&self) -> TimestampMillis {
        self.created_at
    }

    pub(crate) const fn updated_at(&self) -> TimestampMillis {
        self.updated_at
    }

    pub(crate) const fn revision(&self) -> i64 {
        self.revision
    }
}

fn run_to_domain(
    run: &RawVerificationRun,
    input: &RawVerificationInput,
) -> Result<VerificationRun, VerificationStoreError> {
    if input.workspace_id() != run.workspace_id() || input.input_id() != run.input_id() {
        return Err(VerificationStoreError::CorruptRecord(
            "verification_runs.input_binding",
        ));
    }
    VerificationRun::from_parts(
        run.execution_id(),
        run.workspace_id(),
        input.to_domain()?,
        run.catalog_fingerprint(),
        run.state(),
    )
    .map_err(|_| VerificationStoreError::CorruptRecord("verification_runs.evidence"))
}

/// One derived association between an execution and a current Goal
/// requirement.  The ordinal is always read from Goal storage; callers cannot
/// supply it to the begin/replay API.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawVerificationRequirementAssociation {
    execution_id: ExecutionId,
    goal_id: GoalId,
    goal_revision: GoalRevision,
    ordinal: u8,
}

impl RawVerificationRequirementAssociation {
    pub(crate) const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    pub(crate) const fn goal_id(&self) -> GoalId {
        self.goal_id
    }

    pub(crate) const fn goal_revision(&self) -> GoalRevision {
        self.goal_revision
    }

    pub(crate) const fn ordinal(&self) -> u8 {
        self.ordinal
    }
}

fn requirement_to_domain(
    requirement: RawVerificationRequirementAssociation,
) -> Result<VerificationRequirementAssociation, VerificationStoreError> {
    VerificationRequirementAssociation::new(
        requirement.execution_id(),
        requirement.goal_id(),
        requirement.goal_revision(),
        u16::from(requirement.ordinal()),
    )
    .map_err(|_| VerificationStoreError::CorruptRecord("verification_requirement_links.ordinal"))
}

/// Persistence failures and fail-closed evidence violations for verification.
#[derive(Debug, Error)]
pub enum VerificationStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("verification schema object {0} is damaged or missing")]
    DamagedSchema(&'static str),
    #[error("verification record field {0} is corrupt")]
    CorruptRecord(&'static str),
}

/// Create all v31 verification objects from the one canonical DDL source.
pub(crate) fn create_schema(connection: &Connection) -> Result<(), VerificationStoreError> {
    create_schema_objects(connection)
}

/// Add all v31 verification objects inside the caller-owned v30→v31
/// transaction.  Keeping this path on the same DDL authority prevents fresh
/// and migrated databases from drifting.
pub(crate) fn migrate_to_v31(transaction: &Transaction<'_>) -> Result<(), VerificationStoreError> {
    create_schema_objects(transaction)
}

fn create_schema_objects(connection: &Connection) -> Result<(), VerificationStoreError> {
    for sql in [
        EXPECTED_VERIFICATION_INPUTS_TABLE_SQL,
        EXPECTED_VERIFICATION_RUNS_TABLE_SQL,
        EXPECTED_VERIFICATION_REQUIREMENT_LINKS_TABLE_SQL,
        EXPECTED_VERIFICATION_REQUIREMENT_LINKS_GOAL_INDEX_SQL,
    ] {
        connection.execute_batch(sql)?;
    }
    Ok(())
}

pub(crate) fn schema_objects() -> [(&'static str, &'static str); 4] {
    [
        ("table", "verification_inputs"),
        ("table", "verification_runs"),
        ("table", "verification_requirement_links"),
        ("index", "verification_requirement_links_goal_idx"),
    ]
}

/// Validate SQL identity, columns, indexes, and foreign-key targets for v31.
pub(crate) fn validate_schema(connection: &Connection) -> Result<(), VerificationStoreError> {
    validate_schema_sql(
        connection,
        "table",
        "verification_inputs",
        EXPECTED_VERIFICATION_INPUTS_TABLE_SQL,
    )?;
    validate_schema_sql(
        connection,
        "table",
        "verification_runs",
        EXPECTED_VERIFICATION_RUNS_TABLE_SQL,
    )?;
    validate_schema_sql(
        connection,
        "table",
        "verification_requirement_links",
        EXPECTED_VERIFICATION_REQUIREMENT_LINKS_TABLE_SQL,
    )?;
    validate_schema_sql(
        connection,
        "index",
        "verification_requirement_links_goal_idx",
        EXPECTED_VERIFICATION_REQUIREMENT_LINKS_GOAL_INDEX_SQL,
    )?;

    validate_table_columns(
        connection,
        "verification_inputs",
        &EXPECTED_VERIFICATION_INPUT_COLUMNS,
    )?;
    validate_table_columns(
        connection,
        "verification_runs",
        &EXPECTED_VERIFICATION_RUN_COLUMNS,
    )?;
    validate_table_columns(
        connection,
        "verification_requirement_links",
        &EXPECTED_VERIFICATION_REQUIREMENT_LINK_COLUMNS,
    )?;
    validate_index_columns(
        connection,
        "verification_requirement_links_goal_idx",
        &["goal_id", "goal_revision", "ordinal", "execution_id"],
    )?;

    validate_foreign_keys(
        connection,
        "verification_inputs",
        &[("workspace", "workspace_id", "workspace_id")],
    )?;
    validate_foreign_keys(
        connection,
        "verification_runs",
        &[
            ("executions", "execution_id", "execution_id"),
            ("workspace", "workspace_id", "workspace_id"),
            ("verification_inputs", "input_id", "input_id"),
        ],
    )?;
    validate_foreign_keys(
        connection,
        "verification_requirement_links",
        &[
            ("verification_runs", "execution_id", "execution_id"),
            ("goals", "goal_id", "goal_id"),
        ],
    )
}

fn get_input(
    connection: &Connection,
    id: VerificationInputId,
) -> Result<Option<RawVerificationInput>, VerificationStoreError> {
    connection
        .query_row(
            "SELECT input_id, workspace_id, policy, fingerprint, file_count,
                    total_bytes, created_at_ms, revision
             FROM verification_inputs WHERE input_id = ?1",
            params![id.into_uuid().as_bytes()],
            decode_input_row,
        )
        .optional()
        .map_err(VerificationStoreError::from)
}

fn get_run(
    connection: &Connection,
    id: ExecutionId,
) -> Result<Option<RawVerificationRun>, VerificationStoreError> {
    connection
        .query_row(
            "SELECT r.execution_id, r.workspace_id, r.input_id, r.state, r.output_integrity,
                    r.output_fingerprint, r.created_at_ms,
                    r.updated_at_ms, r.revision, e.catalog_fingerprint
             FROM verification_runs AS r
             LEFT JOIN execution_command_evidence AS e ON e.execution_id = r.execution_id
             WHERE r.execution_id = ?1",
            params![id.into_uuid().as_bytes()],
            decode_run_row,
        )
        .optional()
        .map_err(VerificationStoreError::from)
}

/// Full immutable evidence for one observed execution. Caller owns the read
/// transaction and scope fence; no live Agent/session is manufactured here.
pub(crate) fn observation_snapshot(
    connection: &Connection,
    header: &forge_domain::ExecutionObservationHeader,
) -> Result<Option<forge_domain::VerificationEvidenceSnapshot>, VerificationStoreError> {
    let Some(run) = get_run(connection, header.id())? else {
        return Ok(None);
    };
    let input = get_input(connection, run.input_id())?.ok_or(
        VerificationStoreError::CorruptRecord("verification_runs.input_missing"),
    )?;
    let requirements = get_requirement_links(connection, header.id())?
        .into_iter()
        .map(requirement_to_domain)
        .collect::<Result<Vec<_>, _>>()?;
    build_observation_snapshot(header, &run, &input, requirements).map(Some)
}

fn build_observation_snapshot(
    header: &forge_domain::ExecutionObservationHeader,
    run: &RawVerificationRun,
    input: &RawVerificationInput,
    requirements: Vec<VerificationRequirementAssociation>,
) -> Result<forge_domain::VerificationEvidenceSnapshot, VerificationStoreError> {
    let revision = u64::try_from(run.revision())
        .map_err(|_| VerificationStoreError::CorruptRecord("verification_runs.revision"))?;
    forge_domain::VerificationEvidenceSnapshot::new(
        header,
        run_to_domain(run, input)?,
        run.created_at(),
        run.updated_at(),
        revision,
        requirements,
    )
    .map_err(|_| VerificationStoreError::CorruptRecord("verification_observation.evidence"))
}

fn get_requirement_links(
    connection: &Connection,
    execution_id: ExecutionId,
) -> Result<Vec<RawVerificationRequirementAssociation>, VerificationStoreError> {
    let mut statement = connection.prepare(
        "SELECT execution_id, goal_id, goal_revision, ordinal
         FROM verification_requirement_links
         WHERE execution_id = ?1
         ORDER BY goal_id ASC, goal_revision ASC, ordinal ASC",
    )?;
    let rows = statement.query_map(
        params![execution_id.into_uuid().as_bytes()],
        decode_requirement_row,
    )?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(VerificationStoreError::from)
}

fn decode_input_row(row: &Row<'_>) -> rusqlite::Result<RawVerificationInput> {
    decode_input_row_inner(row).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(error))
    })
}

fn decode_input_row_inner(row: &Row<'_>) -> Result<RawVerificationInput, VerificationStoreError> {
    decode_input_row_inner_at(row, 0)
}

fn decode_input_row_inner_at(
    row: &Row<'_>,
    offset: usize,
) -> Result<RawVerificationInput, VerificationStoreError> {
    let raw_input_id = row.get::<_, Vec<u8>>(offset)?;
    let raw_workspace_id = row.get::<_, Vec<u8>>(offset + 1)?;
    let input_id = decode_input_id(&raw_input_id)?;
    let workspace_id = decode_workspace_id(&raw_workspace_id)?;
    let policy = decode_policy(row.get(offset + 2)?)?;
    let fingerprint = decode_input_fingerprint(row.get(offset + 3)?)?;
    let file_count = decode_file_count(row.get(offset + 4)?)?;
    let total_bytes = decode_total_bytes(row.get(offset + 5)?)?;
    let created_at = decode_timestamp(row.get(offset + 6)?, "verification_inputs.created_at_ms")?;
    let revision: i64 = row.get(offset + 7)?;
    if revision != 1 {
        return Err(VerificationStoreError::CorruptRecord(
            "verification_inputs.revision",
        ));
    }
    Ok(RawVerificationInput {
        input_id,
        workspace_id,
        policy,
        fingerprint,
        file_count,
        total_bytes,
        created_at,
        revision,
    })
}

fn decode_run_row(row: &Row<'_>) -> rusqlite::Result<RawVerificationRun> {
    decode_run_row_inner(row).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(error))
    })
}

fn decode_run_row_inner(row: &Row<'_>) -> Result<RawVerificationRun, VerificationStoreError> {
    let raw_execution_id = row.get::<_, Vec<u8>>(0)?;
    let raw_workspace_id = row.get::<_, Vec<u8>>(1)?;
    let raw_input_id = row.get::<_, Vec<u8>>(2)?;
    let execution_id = decode_execution_id(&raw_execution_id)?;
    let workspace_id = decode_workspace_id(&raw_workspace_id)?;
    let input_id = decode_input_id(&raw_input_id)?;
    let state_value: i64 = row.get(3)?;
    let output_integrity = row
        .get::<_, Option<i64>>(4)?
        .map(decode_output_integrity)
        .transpose()?;
    let output_fingerprint = row
        .get::<_, Option<Vec<u8>>>(5)?
        .map(decode_output_fingerprint)
        .transpose()?;
    let created_at = decode_timestamp(row.get(6)?, "verification_runs.created_at_ms")?;
    let updated_at = decode_timestamp(row.get(7)?, "verification_runs.updated_at_ms")?;
    let revision: i64 = row.get(8)?;
    let catalog_fingerprint = row
        .get::<_, Option<Vec<u8>>>(9)?
        .map(decode_catalog_fingerprint)
        .transpose()?;
    if revision < 1 || updated_at.get() < created_at.get() {
        return Err(VerificationStoreError::CorruptRecord(
            "verification_runs.revision_or_timestamp",
        ));
    }
    let state = decode_run_state(state_value, output_integrity, output_fingerprint)?;
    Ok(RawVerificationRun {
        execution_id,
        workspace_id,
        input_id,
        catalog_fingerprint,
        state,
        created_at,
        updated_at,
        revision,
    })
}

fn decode_requirement_row(
    row: &Row<'_>,
) -> rusqlite::Result<RawVerificationRequirementAssociation> {
    decode_requirement_row_inner(row).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(error))
    })
}

fn decode_requirement_row_inner(
    row: &Row<'_>,
) -> Result<RawVerificationRequirementAssociation, VerificationStoreError> {
    let raw_execution_id = row.get::<_, Vec<u8>>(0)?;
    let raw_goal_id = row.get::<_, Vec<u8>>(1)?;
    let execution_id = decode_execution_id(&raw_execution_id)?;
    let goal_id = decode_goal_id(&raw_goal_id)?;
    let goal_revision = GoalRevision::new(row.get(2)?).map_err(|_| {
        VerificationStoreError::CorruptRecord("verification_requirement_links.goal_revision")
    })?;
    let ordinal = u8::try_from(row.get::<_, i64>(3)?)
        .ok()
        .filter(|ordinal| *ordinal <= 31)
        .ok_or(VerificationStoreError::CorruptRecord(
            "verification_requirement_links.ordinal",
        ))?;
    Ok(RawVerificationRequirementAssociation {
        execution_id,
        goal_id,
        goal_revision,
        ordinal,
    })
}

fn decode_output_integrity(
    value: i64,
) -> Result<VerificationOutputIntegrity, VerificationStoreError> {
    match value {
        0 => Ok(VerificationOutputIntegrity::Complete),
        1 => Ok(VerificationOutputIntegrity::Gapped),
        2 => Ok(VerificationOutputIntegrity::Truncated),
        3 => Ok(VerificationOutputIntegrity::GappedAndTruncated),
        _ => Err(VerificationStoreError::CorruptRecord(
            "verification_runs.output_integrity",
        )),
    }
}

fn decode_run_state(
    state: i64,
    output_integrity: Option<VerificationOutputIntegrity>,
    output_fingerprint: Option<VerificationOutputFingerprint>,
) -> Result<VerificationRunState, VerificationStoreError> {
    let status = match state {
        0 => {
            if output_integrity.is_some() || output_fingerprint.is_some() {
                return Err(VerificationStoreError::CorruptRecord(
                    "verification_runs.output_evidence",
                ));
            }
            return Ok(VerificationRunState::Starting);
        }
        1 => VerificationRunTerminalStatus::new(
            VerificationRunDisposition::Accepted,
            output_fingerprint,
            output_integrity,
        ),
        2 => VerificationRunTerminalStatus::new(
            VerificationRunDisposition::Rejected,
            output_fingerprint,
            output_integrity,
        ),
        3 => VerificationRunTerminalStatus::new(
            VerificationRunDisposition::Incomplete,
            output_fingerprint,
            output_integrity,
        ),
        4 => VerificationRunTerminalStatus::recovery_required(output_fingerprint, output_integrity),
        _ => {
            return Err(VerificationStoreError::CorruptRecord(
                "verification_runs.state",
            ));
        }
    }
    .map_err(|_| VerificationStoreError::CorruptRecord("verification_runs.output_evidence"))?;
    Ok(VerificationRunState::terminal(status))
}

fn decode_input_id(value: &[u8]) -> Result<VerificationInputId, VerificationStoreError> {
    Ok(VerificationInputId::from_uuid(decode_uuid(
        "verification_inputs.input_id",
        value,
    )?))
}

fn decode_execution_id(value: &[u8]) -> Result<ExecutionId, VerificationStoreError> {
    Ok(ExecutionId::from_uuid(decode_uuid(
        "verification_runs.execution_id",
        value,
    )?))
}

fn decode_goal_id(value: &[u8]) -> Result<GoalId, VerificationStoreError> {
    Ok(GoalId::from_uuid(decode_uuid(
        "verification_requirement_links.goal_id",
        value,
    )?))
}

fn decode_workspace_id(value: &[u8]) -> Result<WorkspaceId, VerificationStoreError> {
    Ok(WorkspaceId::from_uuid(decode_uuid(
        "verification.workspace_id",
        value,
    )?))
}

fn decode_uuid(field: &'static str, value: &[u8]) -> Result<uuid::Uuid, VerificationStoreError> {
    if value.len() != ID_BYTES {
        return Err(VerificationStoreError::CorruptRecord(field));
    }
    uuid::Uuid::from_slice(value).map_err(|_| VerificationStoreError::CorruptRecord(field))
}

fn decode_policy(value: i64) -> Result<VerificationInputPolicy, VerificationStoreError> {
    let value = u32::try_from(value)
        .map_err(|_| VerificationStoreError::CorruptRecord("verification_inputs.policy"))?;
    VerificationInputPolicy::from_version(value)
        .map_err(|_| VerificationStoreError::CorruptRecord("verification_inputs.policy"))
}

fn decode_input_fingerprint(
    value: Vec<u8>,
) -> Result<VerificationInputFingerprint, VerificationStoreError> {
    let bytes = decode_fixed_bytes("verification_inputs.fingerprint", value)?;
    Ok(VerificationInputFingerprint::from_bytes(bytes))
}

fn decode_catalog_fingerprint(
    value: Vec<u8>,
) -> Result<ProjectCommandCatalogFingerprint, VerificationStoreError> {
    let bytes = decode_fixed_bytes("verification_runs.catalog_fingerprint", value)?;
    Ok(ProjectCommandCatalogFingerprint::from_hash(
        FileContentHash::from_bytes(bytes),
    ))
}

fn decode_output_fingerprint(
    value: Vec<u8>,
) -> Result<VerificationOutputFingerprint, VerificationStoreError> {
    Ok(VerificationOutputFingerprint::from_bytes(
        decode_fixed_bytes("verification_runs.output_fingerprint", value)?,
    ))
}

fn decode_fixed_bytes<const N: usize>(
    field: &'static str,
    value: Vec<u8>,
) -> Result<[u8; N], VerificationStoreError> {
    value
        .try_into()
        .map_err(|_| VerificationStoreError::CorruptRecord(field))
}

fn decode_file_count(value: i64) -> Result<u32, VerificationStoreError> {
    u32::try_from(value)
        .ok()
        .filter(|value| i64::from(*value) <= MAX_VERIFICATION_INPUT_FILES_I64)
        .ok_or(VerificationStoreError::CorruptRecord(
            "verification_inputs.file_count",
        ))
}

fn decode_total_bytes(value: i64) -> Result<FileByteCount, VerificationStoreError> {
    u64::try_from(value)
        .ok()
        .filter(|value| *value <= MAX_VERIFICATION_INPUT_BYTES)
        .map(FileByteCount::new)
        .ok_or(VerificationStoreError::CorruptRecord(
            "verification_inputs.total_bytes",
        ))
}

fn decode_timestamp(
    value: i64,
    field: &'static str,
) -> Result<TimestampMillis, VerificationStoreError> {
    TimestampMillis::new(value).map_err(|_| VerificationStoreError::CorruptRecord(field))
}

fn validate_schema_sql(
    connection: &Connection,
    kind: &str,
    name: &'static str,
    expected: &str,
) -> Result<(), VerificationStoreError> {
    let actual: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
            params![kind, name],
            |row| row.get(0),
        )
        .optional()?;
    if actual.as_deref().map(normalize_sql) != Some(normalize_sql(expected)) {
        return Err(VerificationStoreError::DamagedSchema(name));
    }
    Ok(())
}

fn validate_table_columns(
    connection: &Connection,
    table: &'static str,
    expected: &[(&str, &str, i64, i64)],
) -> Result<(), VerificationStoreError> {
    let pragma = match table {
        "verification_inputs" => "PRAGMA table_info(verification_inputs)",
        "verification_runs" => "PRAGMA table_info(verification_runs)",
        "verification_requirement_links" => "PRAGMA table_info(verification_requirement_links)",
        _ => return Err(VerificationStoreError::DamagedSchema(table)),
    };
    let mut statement = connection.prepare(pragma)?;
    let actual = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let matches = actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(actual, expected)| {
            actual.0 == expected.0
                && actual.1 == expected.1
                && actual.2 == expected.2
                && actual.3 == expected.3
        });
    if !matches {
        return Err(VerificationStoreError::DamagedSchema(table));
    }
    Ok(())
}

fn validate_index_columns(
    connection: &Connection,
    index: &'static str,
    expected: &[&str],
) -> Result<(), VerificationStoreError> {
    let pragma = match index {
        "verification_requirement_links_goal_idx" => {
            "PRAGMA index_info(verification_requirement_links_goal_idx)"
        }
        _ => return Err(VerificationStoreError::DamagedSchema(index)),
    };
    let mut statement = connection.prepare(pragma)?;
    let actual = statement
        .query_map([], |row| row.get::<_, String>(2))?
        .collect::<Result<Vec<_>, _>>()?;
    if actual.as_slice() != expected {
        return Err(VerificationStoreError::DamagedSchema(index));
    }
    Ok(())
}

fn validate_foreign_keys(
    connection: &Connection,
    table: &'static str,
    expected: &[(&str, &str, &str)],
) -> Result<(), VerificationStoreError> {
    let pragma = match table {
        "verification_inputs" => "PRAGMA foreign_key_list(verification_inputs)",
        "verification_runs" => "PRAGMA foreign_key_list(verification_runs)",
        "verification_requirement_links" => {
            "PRAGMA foreign_key_list(verification_requirement_links)"
        }
        _ => return Err(VerificationStoreError::DamagedSchema(table)),
    };
    let mut statement = connection.prepare(pragma)?;
    let mut actual = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut expected = expected.to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    let matches = actual.len() == expected.len()
        && actual.iter().zip(&expected).all(|(actual, expected)| {
            actual.0 == expected.0 && actual.1 == expected.1 && actual.2 == expected.2
        });
    if !matches {
        return Err(VerificationStoreError::DamagedSchema(table));
    }
    Ok(())
}
