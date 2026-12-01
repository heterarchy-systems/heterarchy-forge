//! Durable persistence for isolated DAG-node candidates and their
//! cryptographically bound verification-input executions.

use std::collections::{HashMap, HashSet};

use forge_domain::{
    ActivityId, DagNodeId, DagNodeRevision, DagRevisionNumber, ExecutionId, GoalId, GoalRevision,
    TimestampMillis, VerificationInputFingerprint, VerificationInputId, WorkspaceId,
    WorkspaceRevision,
};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params, params_from_iter};
use thiserror::Error;
use uuid::Uuid;

const DIGEST_BYTES: usize = 32;
const ID_BYTES: usize = 16;
const MAX_ACCEPTANCE_REASON_BYTES: usize = 128;
const MAX_VIOLATION_PATH_BYTES: usize = 4096;

const EXPECTED_CANDIDATES_TABLE_SQL: &str = "CREATE TABLE dag_node_candidates (
    candidate_request_id BLOB PRIMARY KEY NOT NULL CHECK(length(candidate_request_id) = 16 AND candidate_request_id != zeroblob(16)),
    request_digest BLOB NOT NULL CHECK(length(request_digest) = 32),
    workspace_id BLOB NOT NULL CHECK(length(workspace_id) = 16),
    workspace_revision INTEGER NOT NULL CHECK(workspace_revision >= 1),
    activity_id BLOB NOT NULL CHECK(length(activity_id) = 16),
    goal_id BLOB NOT NULL CHECK(length(goal_id) = 16),
    goal_created_at_ms INTEGER NOT NULL CHECK(goal_created_at_ms >= 0),
    goal_revision INTEGER NOT NULL CHECK(goal_revision >= 1),
    dag_revision INTEGER NOT NULL CHECK(dag_revision >= 1),
    node_id BLOB NOT NULL CHECK(length(node_id) = 16),
    node_created_at_ms INTEGER NOT NULL CHECK(node_created_at_ms >= 0),
    expected_node_revision INTEGER NOT NULL CHECK(expected_node_revision >= 1),
    provider_snapshot_id BLOB CHECK(provider_snapshot_id IS NULL OR (length(provider_snapshot_id) = 16 AND provider_snapshot_id != zeroblob(16))),
    input_commit_oid TEXT NOT NULL CHECK(length(input_commit_oid) IN (40, 64)),
    input_tree_blake3 TEXT NOT NULL CHECK(length(input_tree_blake3) = 64),
    input_file_count INTEGER NOT NULL CHECK(input_file_count >= 0),
    candidate_commit_oid TEXT NOT NULL CHECK(length(candidate_commit_oid) IN (40, 64)),
    candidate_tree_blake3 TEXT NOT NULL CHECK(length(candidate_tree_blake3) = 64),
    candidate_file_count INTEGER NOT NULL CHECK(candidate_file_count >= 0),
    sealed_at_ms INTEGER NOT NULL CHECK(sealed_at_ms >= goal_created_at_ms),
    write_scope_confined INTEGER NOT NULL CHECK(write_scope_confined IN (0, 1)),
    violation_path TEXT CHECK((write_scope_confined = 1 AND violation_path IS NULL) OR (write_scope_confined = 0 AND violation_path IS NOT NULL AND length(CAST(violation_path AS BLOB)) BETWEEN 1 AND 4096)),
    acceptance_state INTEGER NOT NULL CHECK(acceptance_state IN (0, 1, 2)),
    acceptance_reason TEXT CHECK(acceptance_reason IS NULL OR length(CAST(acceptance_reason AS BLOB)) BETWEEN 1 AND 128),
    gate_execution_id BLOB CHECK(gate_execution_id IS NULL OR (length(gate_execution_id) = 16 AND gate_execution_id != zeroblob(16))),
    completion_request_id BLOB CHECK(completion_request_id IS NULL OR (length(completion_request_id) = 16 AND completion_request_id != zeroblob(16))),
    accepted_at_ms INTEGER CHECK(accepted_at_ms IS NULL OR accepted_at_ms >= sealed_at_ms),
    FOREIGN KEY(goal_id, goal_created_at_ms, dag_revision, node_id, node_created_at_ms) REFERENCES goal_dag_node_verification_declarations(goal_id, goal_created_at_ms, dag_revision, node_id, node_created_at_ms),
    CHECK((acceptance_state = 0 AND completion_request_id IS NULL AND accepted_at_ms IS NULL)
       OR (acceptance_state = 1 AND write_scope_confined = 1 AND gate_execution_id IS NOT NULL AND completion_request_id IS NOT NULL AND accepted_at_ms IS NOT NULL)
       OR (acceptance_state = 2 AND acceptance_reason IS NOT NULL AND completion_request_id IS NULL AND accepted_at_ms IS NULL))
)";

const EXPECTED_CANDIDATES_SCOPE_INDEX_SQL: &str = "CREATE INDEX dag_node_candidates_scope_idx ON dag_node_candidates(workspace_id, activity_id, goal_id, goal_created_at_ms, dag_revision, node_id, expected_node_revision, sealed_at_ms DESC, candidate_request_id DESC)";

const EXPECTED_CANDIDATES_VERIFIED_UNIQUE_INDEX_SQL: &str = "CREATE UNIQUE INDEX dag_node_candidates_verified_unique_idx ON dag_node_candidates(goal_id, goal_created_at_ms, dag_revision, node_id, expected_node_revision) WHERE acceptance_state = 1";

const EXPECTED_CANDIDATES_COMPLETION_UNIQUE_INDEX_SQL: &str = "CREATE UNIQUE INDEX dag_node_candidates_completion_unique_idx ON dag_node_candidates(completion_request_id) WHERE completion_request_id IS NOT NULL";

const EXPECTED_VERIFICATIONS_TABLE_SQL: &str = "CREATE TABLE dag_node_candidate_verifications (
    execution_id BLOB PRIMARY KEY NOT NULL CHECK(length(execution_id) = 16 AND execution_id != zeroblob(16)),
    candidate_request_id BLOB NOT NULL REFERENCES dag_node_candidates(candidate_request_id) CHECK(length(candidate_request_id) = 16 AND candidate_request_id != zeroblob(16)),
    verification_input_id BLOB NOT NULL CHECK(length(verification_input_id) = 16 AND verification_input_id != zeroblob(16)),
    verification_input_fingerprint TEXT NOT NULL CHECK(length(verification_input_fingerprint) = 75 AND verification_input_fingerprint LIKE 'blake3-256:%'),
    candidate_commit_oid TEXT NOT NULL CHECK(length(candidate_commit_oid) IN (40, 64)),
    candidate_tree_blake3 TEXT NOT NULL CHECK(length(candidate_tree_blake3) = 64),
    candidate_file_count INTEGER NOT NULL CHECK(candidate_file_count >= 0),
    bound_at_ms INTEGER NOT NULL CHECK(bound_at_ms >= 0)
)";

const EXPECTED_VERIFICATIONS_CANDIDATE_INDEX_SQL: &str = "CREATE INDEX dag_node_candidate_verifications_candidate_idx ON dag_node_candidate_verifications(candidate_request_id, bound_at_ms DESC, execution_id DESC)";

const OBJECTS: [(&str, &str, &str); 6] = [
    (
        "table",
        "dag_node_candidates",
        EXPECTED_CANDIDATES_TABLE_SQL,
    ),
    (
        "index",
        "dag_node_candidates_scope_idx",
        EXPECTED_CANDIDATES_SCOPE_INDEX_SQL,
    ),
    (
        "index",
        "dag_node_candidates_verified_unique_idx",
        EXPECTED_CANDIDATES_VERIFIED_UNIQUE_INDEX_SQL,
    ),
    (
        "index",
        "dag_node_candidates_completion_unique_idx",
        EXPECTED_CANDIDATES_COMPLETION_UNIQUE_INDEX_SQL,
    ),
    (
        "table",
        "dag_node_candidate_verifications",
        EXPECTED_VERIFICATIONS_TABLE_SQL,
    ),
    (
        "index",
        "dag_node_candidate_verifications_candidate_idx",
        EXPECTED_VERIFICATIONS_CANDIDATE_INDEX_SQL,
    ),
];

const SELECT_CANDIDATE_COLUMNS: &str =
    "candidate_request_id, request_digest, workspace_id, workspace_revision,
       activity_id, goal_id, goal_created_at_ms, goal_revision, dag_revision,
       node_id, node_created_at_ms, expected_node_revision, provider_snapshot_id,
       input_commit_oid, input_tree_blake3, input_file_count,
       candidate_commit_oid, candidate_tree_blake3, candidate_file_count,
       sealed_at_ms, write_scope_confined, violation_path, acceptance_state,
       acceptance_reason, gate_execution_id, completion_request_id, accepted_at_ms";

const SELECT_VERIFICATION_COLUMNS: &str =
    "execution_id, candidate_request_id, verification_input_id,
       verification_input_fingerprint, candidate_commit_oid,
       candidate_tree_blake3, candidate_file_count, bound_at_ms";

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DagNodeCandidateAcceptanceState {
    PendingVerification,
    Verified,
    Rejected,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCandidateWrite {
    candidate_request_id: Uuid,
    request_digest: [u8; DIGEST_BYTES],
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    node_created_at: TimestampMillis,
    expected_node_revision: DagNodeRevision,
    provider_snapshot_id: Option<Uuid>,
    input_commit_oid: String,
    input_tree_blake3: String,
    input_file_count: u64,
    candidate_commit_oid: String,
    candidate_tree_blake3: String,
    candidate_file_count: u64,
    sealed_at: TimestampMillis,
    write_scope_confined: bool,
    violation_path: Option<String>,
}

impl DagNodeCandidateWrite {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        candidate_request_id: Uuid,
        request_digest: [u8; DIGEST_BYTES],
        workspace_id: WorkspaceId,
        workspace_revision: WorkspaceRevision,
        activity_id: ActivityId,
        goal_id: GoalId,
        goal_created_at: TimestampMillis,
        goal_revision: GoalRevision,
        dag_revision: DagRevisionNumber,
        node_id: DagNodeId,
        node_created_at: TimestampMillis,
        expected_node_revision: DagNodeRevision,
        provider_snapshot_id: Option<Uuid>,
        input_commit_oid: String,
        input_tree_blake3: String,
        input_file_count: u64,
        candidate_commit_oid: String,
        candidate_tree_blake3: String,
        candidate_file_count: u64,
        sealed_at: TimestampMillis,
        write_scope_confined: bool,
        violation_path: Option<String>,
    ) -> Result<Self, DagNodeCandidateStoreError> {
        if candidate_request_id.is_nil()
            || sealed_at.get() < goal_created_at.get()
            || provider_snapshot_id.is_some_and(|value| value.is_nil())
            || !valid_commit_oid(&input_commit_oid)
            || !valid_tree_digest(&input_tree_blake3)
            || i64::try_from(input_file_count).is_err()
            || !valid_commit_oid(&candidate_commit_oid)
            || !valid_tree_digest(&candidate_tree_blake3)
            || i64::try_from(candidate_file_count).is_err()
        {
            return Err(DagNodeCandidateStoreError::InvalidInput);
        }
        match (write_scope_confined, violation_path.as_deref()) {
            (true, None) => {}
            (false, Some(path)) if !path.is_empty() && path.len() <= MAX_VIOLATION_PATH_BYTES => {}
            _ => return Err(DagNodeCandidateStoreError::InvalidInput),
        }
        Ok(Self {
            candidate_request_id,
            request_digest,
            workspace_id,
            workspace_revision,
            activity_id,
            goal_id,
            goal_created_at,
            goal_revision,
            dag_revision,
            node_id,
            node_created_at,
            expected_node_revision,
            provider_snapshot_id,
            input_commit_oid,
            input_tree_blake3,
            input_file_count,
            candidate_commit_oid,
            candidate_tree_blake3,
            candidate_file_count,
            sealed_at,
            write_scope_confined,
            violation_path,
        })
    }

    pub const fn candidate_request_id(&self) -> Uuid {
        self.candidate_request_id
    }

    pub const fn request_digest(&self) -> &[u8; DIGEST_BYTES] {
        &self.request_digest
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCandidateRecord {
    candidate_request_id: Uuid,
    request_digest: [u8; DIGEST_BYTES],
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    node_created_at: TimestampMillis,
    expected_node_revision: DagNodeRevision,
    provider_snapshot_id: Option<Uuid>,
    input_commit_oid: String,
    input_tree_blake3: String,
    input_file_count: u64,
    candidate_commit_oid: String,
    candidate_tree_blake3: String,
    candidate_file_count: u64,
    sealed_at: TimestampMillis,
    write_scope_confined: bool,
    violation_path: Option<String>,
    acceptance_state: DagNodeCandidateAcceptanceState,
    acceptance_reason: Option<String>,
    gate_execution_id: Option<ExecutionId>,
    completion_request_id: Option<Uuid>,
    accepted_at: Option<TimestampMillis>,
}

impl DagNodeCandidateRecord {
    pub const fn candidate_request_id(&self) -> Uuid {
        self.candidate_request_id
    }

    pub const fn request_digest(&self) -> &[u8; DIGEST_BYTES] {
        &self.request_digest
    }

    pub const fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id
    }

    pub const fn workspace_revision(&self) -> WorkspaceRevision {
        self.workspace_revision
    }

    pub const fn activity_id(&self) -> ActivityId {
        self.activity_id
    }

    pub const fn goal_id(&self) -> GoalId {
        self.goal_id
    }

    pub const fn goal_created_at(&self) -> TimestampMillis {
        self.goal_created_at
    }

    pub const fn goal_revision(&self) -> GoalRevision {
        self.goal_revision
    }

    pub const fn dag_revision(&self) -> DagRevisionNumber {
        self.dag_revision
    }

    pub const fn node_id(&self) -> DagNodeId {
        self.node_id
    }

    pub const fn node_created_at(&self) -> TimestampMillis {
        self.node_created_at
    }

    pub const fn expected_node_revision(&self) -> DagNodeRevision {
        self.expected_node_revision
    }

    pub const fn provider_snapshot_id(&self) -> Option<Uuid> {
        self.provider_snapshot_id
    }

    pub fn input_commit_oid(&self) -> &str {
        &self.input_commit_oid
    }

    pub fn input_tree_blake3(&self) -> &str {
        &self.input_tree_blake3
    }

    pub const fn input_file_count(&self) -> u64 {
        self.input_file_count
    }

    pub fn candidate_commit_oid(&self) -> &str {
        &self.candidate_commit_oid
    }

    pub fn candidate_tree_blake3(&self) -> &str {
        &self.candidate_tree_blake3
    }

    pub const fn candidate_file_count(&self) -> u64 {
        self.candidate_file_count
    }

    pub const fn sealed_at(&self) -> TimestampMillis {
        self.sealed_at
    }

    pub const fn write_scope_confined(&self) -> bool {
        self.write_scope_confined
    }

    pub fn violation_path(&self) -> Option<&str> {
        self.violation_path.as_deref()
    }

    pub const fn acceptance_state(&self) -> DagNodeCandidateAcceptanceState {
        self.acceptance_state
    }

    pub fn acceptance_reason(&self) -> Option<&str> {
        self.acceptance_reason.as_deref()
    }

    pub const fn gate_execution_id(&self) -> Option<ExecutionId> {
        self.gate_execution_id
    }

    pub const fn completion_request_id(&self) -> Option<Uuid> {
        self.completion_request_id
    }

    pub const fn accepted_at(&self) -> Option<TimestampMillis> {
        self.accepted_at
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCandidateVerificationBinding {
    execution_id: ExecutionId,
    candidate_request_id: Uuid,
    verification_input_id: VerificationInputId,
    verification_input_fingerprint: String,
    candidate_commit_oid: String,
    candidate_tree_blake3: String,
    candidate_file_count: u64,
    bound_at: TimestampMillis,
}

impl DagNodeCandidateVerificationBinding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        execution_id: ExecutionId,
        candidate_request_id: Uuid,
        verification_input_id: VerificationInputId,
        verification_input_fingerprint: VerificationInputFingerprint,
        candidate_commit_oid: String,
        candidate_tree_blake3: String,
        candidate_file_count: u64,
        bound_at: TimestampMillis,
    ) -> Result<Self, DagNodeCandidateStoreError> {
        let fingerprint_hex = verification_input_fingerprint.to_string();
        if execution_id.into_uuid().is_nil()
            || candidate_request_id.is_nil()
            || verification_input_id.into_uuid().is_nil()
            || !valid_verification_input_fingerprint(&fingerprint_hex)
            || !valid_commit_oid(&candidate_commit_oid)
            || !valid_tree_digest(&candidate_tree_blake3)
            || i64::try_from(candidate_file_count).is_err()
        {
            return Err(DagNodeCandidateStoreError::InvalidInput);
        }
        Ok(Self {
            execution_id,
            candidate_request_id,
            verification_input_id,
            verification_input_fingerprint: fingerprint_hex,
            candidate_commit_oid,
            candidate_tree_blake3,
            candidate_file_count,
            bound_at,
        })
    }

    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    pub const fn candidate_request_id(&self) -> Uuid {
        self.candidate_request_id
    }

    pub const fn verification_input_id(&self) -> VerificationInputId {
        self.verification_input_id
    }

    pub fn verification_input_fingerprint(&self) -> &str {
        &self.verification_input_fingerprint
    }

    pub fn candidate_commit_oid(&self) -> &str {
        &self.candidate_commit_oid
    }

    pub fn candidate_tree_blake3(&self) -> &str {
        &self.candidate_tree_blake3
    }

    pub const fn candidate_file_count(&self) -> u64 {
        self.candidate_file_count
    }

    pub const fn bound_at(&self) -> TimestampMillis {
        self.bound_at
    }
}

#[derive(Debug, Error)]
pub enum DagNodeCandidateStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("DAG node candidate input is invalid")]
    InvalidInput,
    #[error("DAG node candidate identity conflicts with durable state")]
    IdentityConflict,
    #[error("DAG node candidate was not found")]
    NotFound,
    #[error("DAG node candidate record is corrupt: {0}")]
    CorruptRecord(&'static str),
}

pub(crate) fn create_schema(connection: &Connection) -> Result<(), rusqlite::Error> {
    for (_, _, sql) in OBJECTS {
        connection.execute_batch(sql)?;
    }
    Ok(())
}

pub(crate) const fn schema_objects() -> [(&'static str, &'static str); 6] {
    [
        ("table", "dag_node_candidates"),
        ("index", "dag_node_candidates_scope_idx"),
        ("index", "dag_node_candidates_verified_unique_idx"),
        ("index", "dag_node_candidates_completion_unique_idx"),
        ("table", "dag_node_candidate_verifications"),
        ("index", "dag_node_candidate_verifications_candidate_idx"),
    ]
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), DagNodeCandidateStoreError> {
    for (kind, name, expected) in OBJECTS {
        let actual: Option<String> = connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
                params![kind, name],
                |row| row.get(0),
            )
            .optional()?;
        if actual.as_deref().map(normalize_sql) != Some(normalize_sql(expected)) {
            return Err(DagNodeCandidateStoreError::CorruptRecord("schema_shape"));
        }
    }
    Ok(())
}

pub(crate) fn get_by_request_id(
    connection: &Connection,
    candidate_request_id: Uuid,
) -> Result<Option<DagNodeCandidateRecord>, DagNodeCandidateStoreError> {
    let sql = format!(
        "SELECT {SELECT_CANDIDATE_COLUMNS} FROM dag_node_candidates WHERE candidate_request_id = ?1"
    );
    connection
        .query_row(
            &sql,
            params![candidate_request_id.as_bytes()],
            decode_candidate,
        )
        .optional()
        .map_err(Into::into)
}

pub(crate) fn get_by_completion_request_id(
    connection: &Connection,
    completion_request_id: Uuid,
) -> Result<Option<DagNodeCandidateRecord>, DagNodeCandidateStoreError> {
    let sql = format!(
        "SELECT {SELECT_CANDIDATE_COLUMNS} FROM dag_node_candidates WHERE completion_request_id = ?1"
    );
    connection
        .query_row(
            &sql,
            params![completion_request_id.as_bytes()],
            decode_candidate,
        )
        .optional()
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn get_latest_for_node(
    connection: &Connection,
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    node_created_at: TimestampMillis,
    expected_node_revision: DagNodeRevision,
) -> Result<Option<DagNodeCandidateRecord>, DagNodeCandidateStoreError> {
    let sql = format!(
        "SELECT {SELECT_CANDIDATE_COLUMNS}
           FROM dag_node_candidates
          WHERE workspace_id = ?1
            AND workspace_revision = ?2
            AND activity_id = ?3
            AND goal_id = ?4
            AND goal_created_at_ms = ?5
            AND goal_revision = ?6
            AND dag_revision = ?7
            AND node_id = ?8
            AND node_created_at_ms = ?9
            AND expected_node_revision = ?10
          ORDER BY sealed_at_ms DESC, candidate_request_id DESC
          LIMIT 1"
    );
    connection
        .query_row(
            &sql,
            params![
                workspace_id.into_uuid().as_bytes(),
                workspace_revision.get(),
                activity_id.into_uuid().as_bytes(),
                goal_id.into_uuid().as_bytes(),
                goal_created_at.get(),
                goal_revision.get(),
                dag_revision.get(),
                node_id.into_uuid().as_bytes(),
                node_created_at.get(),
                expected_node_revision.get(),
            ],
            decode_candidate,
        )
        .optional()
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn get_latest_for_nodes(
    connection: &Connection,
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    nodes: &[(DagNodeId, TimestampMillis, DagNodeRevision)],
) -> Result<HashMap<DagNodeId, DagNodeCandidateRecord>, DagNodeCandidateStoreError> {
    let mut seen = HashSet::with_capacity(nodes.len());
    let unique_nodes: Vec<(DagNodeId, TimestampMillis, DagNodeRevision)> = nodes
        .iter()
        .copied()
        .filter(|(node_id, _, _)| seen.insert(*node_id))
        .collect();
    let mut result = HashMap::with_capacity(unique_nodes.len());
    for chunk in unique_nodes.chunks(64) {
        let values_sql = vec!["(?,?,?)"; chunk.len()].join(",");
        let sql = format!(
            "WITH requested(req_node_id, req_node_created_at_ms, req_expected_node_revision) AS (VALUES {values_sql}),
             ranked AS (
                 SELECT {SELECT_CANDIDATE_COLUMNS},
                        ROW_NUMBER() OVER (
                            PARTITION BY dag_node_candidates.node_id
                            ORDER BY dag_node_candidates.sealed_at_ms DESC, dag_node_candidates.candidate_request_id DESC
                        ) AS position
                 FROM requested
                 JOIN dag_node_candidates
                   ON dag_node_candidates.workspace_id = ?
                  AND dag_node_candidates.workspace_revision = ?
                  AND dag_node_candidates.activity_id = ?
                  AND dag_node_candidates.goal_id = ?
                  AND dag_node_candidates.goal_created_at_ms = ?
                  AND dag_node_candidates.goal_revision = ?
                  AND dag_node_candidates.dag_revision = ?
                  AND dag_node_candidates.node_id = requested.req_node_id
                  AND dag_node_candidates.node_created_at_ms = requested.req_node_created_at_ms
                  AND dag_node_candidates.expected_node_revision = requested.req_expected_node_revision
             )
             SELECT {SELECT_CANDIDATE_COLUMNS} FROM ranked WHERE position = 1"
        );
        let mut values = Vec::with_capacity(chunk.len() * 3 + 7);
        for &(node_id, node_created_at, expected_node_revision) in chunk {
            values.push(Value::Blob(node_id.into_uuid().as_bytes().to_vec()));
            values.push(Value::Integer(node_created_at.get()));
            values.push(Value::Integer(expected_node_revision.get()));
        }
        values.push(Value::Blob(workspace_id.into_uuid().as_bytes().to_vec()));
        values.push(Value::Integer(workspace_revision.get()));
        values.push(Value::Blob(activity_id.into_uuid().as_bytes().to_vec()));
        values.push(Value::Blob(goal_id.into_uuid().as_bytes().to_vec()));
        values.push(Value::Integer(goal_created_at.get()));
        values.push(Value::Integer(goal_revision.get()));
        values.push(Value::Integer(dag_revision.get()));
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), decode_candidate)?;
        for row in rows {
            let record = row?;
            result.insert(record.node_id(), record);
        }
    }
    Ok(result)
}

pub(crate) fn has_verified_for_node(
    connection: &Connection,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    node_created_at: TimestampMillis,
) -> Result<bool, DagNodeCandidateStoreError> {
    let verified: bool = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM dag_node_candidates
             WHERE goal_id = ?1
               AND goal_created_at_ms = ?2
               AND dag_revision = ?3
               AND node_id = ?4
               AND node_created_at_ms = ?5
               AND acceptance_state = 1
        )",
        params![
            goal_id.into_uuid().as_bytes(),
            goal_created_at.get(),
            dag_revision.get(),
            node_id.into_uuid().as_bytes(),
            node_created_at.get(),
        ],
        |row| row.get(0),
    )?;
    Ok(verified)
}

pub(crate) fn verified_nodes_for_revision(
    connection: &Connection,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    dag_revision: DagRevisionNumber,
    nodes: &[(DagNodeId, TimestampMillis)],
) -> Result<HashSet<DagNodeId>, DagNodeCandidateStoreError> {
    if nodes.is_empty() {
        return Ok(HashSet::new());
    }
    let expected_created_at: HashMap<DagNodeId, TimestampMillis> = nodes.iter().copied().collect();
    let unique_ids: Vec<DagNodeId> = expected_created_at.keys().copied().collect();
    let mut verified = HashSet::with_capacity(unique_ids.len());
    for chunk in unique_ids.chunks(crate::SQLITE_IN_CLAUSE_CHUNK) {
        let sql = format!(
            "SELECT node_id, node_created_at_ms
               FROM dag_node_candidates
              WHERE goal_id = ?1
                AND goal_created_at_ms = ?2
                AND dag_revision = ?3
                AND acceptance_state = 1
                AND node_id IN ({})",
            crate::sql_placeholders(chunk.len())
        );
        let mut values = Vec::with_capacity(3 + chunk.len());
        values.push(Value::Blob(goal_id.into_uuid().as_bytes().to_vec()));
        values.push(Value::Integer(goal_created_at.get()));
        values.push(Value::Integer(dag_revision.get()));
        values.extend(
            chunk
                .iter()
                .map(|id| Value::Blob(id.into_uuid().as_bytes().to_vec())),
        );
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (raw_id, node_created_at_ms) = row?;
            let node_id = DagNodeId::from_uuid(decode_uuid(raw_id, "dag_node_candidates.node_id")?);
            if expected_created_at
                .get(&node_id)
                .is_some_and(|expected| expected.get() == node_created_at_ms)
            {
                verified.insert(node_id);
            }
        }
    }
    Ok(verified)
}

pub(crate) fn record_candidate_in_transaction(
    transaction: &Transaction<'_>,
    write: &DagNodeCandidateWrite,
) -> Result<DagNodeCandidateRecord, DagNodeCandidateStoreError> {
    if let Some(existing) = get_by_request_id(transaction, write.candidate_request_id)? {
        return if candidate_matches_write(&existing, write) {
            Ok(existing)
        } else {
            Err(DagNodeCandidateStoreError::IdentityConflict)
        };
    }

    if has_verified_for_node(
        transaction,
        write.goal_id,
        write.goal_created_at,
        write.dag_revision,
        write.node_id,
        write.node_created_at,
    )? {
        return Err(DagNodeCandidateStoreError::IdentityConflict);
    }

    let (acceptance_state, acceptance_reason) = if write.write_scope_confined {
        (0_i64, Some("awaiting_verification_gate"))
    } else {
        (2_i64, Some("write_scope_violation"))
    };
    let input_file_count = i64::try_from(write.input_file_count)
        .map_err(|_| DagNodeCandidateStoreError::InvalidInput)?;
    let candidate_file_count = i64::try_from(write.candidate_file_count)
        .map_err(|_| DagNodeCandidateStoreError::InvalidInput)?;
    let provider_snapshot_id = write.provider_snapshot_id.map(Uuid::into_bytes);

    transaction.execute(
        "INSERT INTO dag_node_candidates (
            candidate_request_id, request_digest, workspace_id, workspace_revision,
            activity_id, goal_id, goal_created_at_ms, goal_revision, dag_revision,
            node_id, node_created_at_ms, expected_node_revision, provider_snapshot_id,
            input_commit_oid, input_tree_blake3, input_file_count,
            candidate_commit_oid, candidate_tree_blake3, candidate_file_count,
            sealed_at_ms, write_scope_confined, violation_path, acceptance_state,
            acceptance_reason, gate_execution_id, completion_request_id, accepted_at_ms
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, NULL, NULL, NULL
         )",
        params![
            write.candidate_request_id.as_bytes(),
            write.request_digest.as_slice(),
            write.workspace_id.into_uuid().as_bytes(),
            write.workspace_revision.get(),
            write.activity_id.into_uuid().as_bytes(),
            write.goal_id.into_uuid().as_bytes(),
            write.goal_created_at.get(),
            write.goal_revision.get(),
            write.dag_revision.get(),
            write.node_id.into_uuid().as_bytes(),
            write.node_created_at.get(),
            write.expected_node_revision.get(),
            provider_snapshot_id.as_ref().map(<[u8; 16]>::as_slice),
            write.input_commit_oid,
            write.input_tree_blake3,
            input_file_count,
            write.candidate_commit_oid,
            write.candidate_tree_blake3,
            candidate_file_count,
            write.sealed_at.get(),
            i64::from(write.write_scope_confined),
            write.violation_path.as_deref(),
            acceptance_state,
            acceptance_reason,
        ],
    )?;
    get_by_request_id(transaction, write.candidate_request_id)?.ok_or(
        DagNodeCandidateStoreError::CorruptRecord("dag_node_candidates.insert"),
    )
}

pub(crate) fn bind_verification_in_transaction(
    transaction: &Transaction<'_>,
    binding: &DagNodeCandidateVerificationBinding,
) -> Result<DagNodeCandidateVerificationBinding, DagNodeCandidateStoreError> {
    if let Some(existing) = get_verification_binding(transaction, binding.execution_id)? {
        return if existing.candidate_request_id == binding.candidate_request_id
            && existing.verification_input_id == binding.verification_input_id
            && existing.verification_input_fingerprint == binding.verification_input_fingerprint
            && existing.candidate_commit_oid == binding.candidate_commit_oid
            && existing.candidate_tree_blake3 == binding.candidate_tree_blake3
            && existing.candidate_file_count == binding.candidate_file_count
        {
            Ok(existing)
        } else {
            Err(DagNodeCandidateStoreError::IdentityConflict)
        };
    }

    let candidate = get_by_request_id(transaction, binding.candidate_request_id)?
        .ok_or(DagNodeCandidateStoreError::NotFound)?;
    if candidate.candidate_commit_oid != binding.candidate_commit_oid
        || candidate.candidate_tree_blake3 != binding.candidate_tree_blake3
        || candidate.candidate_file_count != binding.candidate_file_count
    {
        return Err(DagNodeCandidateStoreError::IdentityConflict);
    }

    let candidate_file_count = i64::try_from(binding.candidate_file_count)
        .map_err(|_| DagNodeCandidateStoreError::InvalidInput)?;
    transaction.execute(
        "INSERT INTO dag_node_candidate_verifications (
            execution_id, candidate_request_id, verification_input_id,
            verification_input_fingerprint, candidate_commit_oid,
            candidate_tree_blake3, candidate_file_count, bound_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            binding.execution_id.into_uuid().as_bytes(),
            binding.candidate_request_id.as_bytes(),
            binding.verification_input_id.into_uuid().as_bytes(),
            binding.verification_input_fingerprint,
            binding.candidate_commit_oid,
            binding.candidate_tree_blake3,
            candidate_file_count,
            binding.bound_at.get(),
        ],
    )?;
    get_verification_binding(transaction, binding.execution_id)?.ok_or(
        DagNodeCandidateStoreError::CorruptRecord("dag_node_candidate_verifications.insert"),
    )
}

pub(crate) fn get_verification_binding(
    connection: &Connection,
    execution_id: ExecutionId,
) -> Result<Option<DagNodeCandidateVerificationBinding>, DagNodeCandidateStoreError> {
    let sql = format!(
        "SELECT {SELECT_VERIFICATION_COLUMNS}
           FROM dag_node_candidate_verifications
          WHERE execution_id = ?1"
    );
    connection
        .query_row(
            &sql,
            params![execution_id.into_uuid().as_bytes()],
            decode_verification_binding,
        )
        .optional()
        .map_err(Into::into)
}

pub(crate) fn get_latest_verification_binding_for_candidate(
    connection: &Connection,
    candidate_request_id: Uuid,
) -> Result<Option<DagNodeCandidateVerificationBinding>, DagNodeCandidateStoreError> {
    let sql = format!(
        "SELECT {SELECT_VERIFICATION_COLUMNS}
           FROM dag_node_candidate_verifications
          WHERE candidate_request_id = ?1
          ORDER BY bound_at_ms DESC, execution_id DESC
          LIMIT 1"
    );
    connection
        .query_row(
            &sql,
            params![candidate_request_id.as_bytes()],
            decode_verification_binding,
        )
        .optional()
        .map_err(Into::into)
}

pub(crate) fn get_latest_verification_bindings_for_candidates(
    connection: &Connection,
    candidate_request_ids: &[Uuid],
) -> Result<HashMap<Uuid, DagNodeCandidateVerificationBinding>, DagNodeCandidateStoreError> {
    let mut seen = HashSet::with_capacity(candidate_request_ids.len());
    let unique_ids: Vec<Uuid> = candidate_request_ids
        .iter()
        .copied()
        .filter(|id| seen.insert(*id))
        .collect();
    let mut result = HashMap::with_capacity(unique_ids.len());
    for chunk in unique_ids.chunks(crate::SQLITE_IN_CLAUSE_CHUNK) {
        let sql = format!(
            "WITH ranked AS (
                 SELECT {SELECT_VERIFICATION_COLUMNS},
                        ROW_NUMBER() OVER (
                            PARTITION BY candidate_request_id
                            ORDER BY bound_at_ms DESC, execution_id DESC
                        ) AS position
                 FROM dag_node_candidate_verifications
                 WHERE candidate_request_id IN ({})
             )
             SELECT {SELECT_VERIFICATION_COLUMNS} FROM ranked WHERE position = 1",
            crate::sql_placeholders(chunk.len())
        );
        let values: Vec<Value> = chunk
            .iter()
            .map(|id| Value::Blob(id.as_bytes().to_vec()))
            .collect();
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), decode_verification_binding)?;
        for row in rows {
            let binding = row?;
            result.insert(binding.candidate_request_id(), binding);
        }
    }
    Ok(result)
}

pub(crate) fn mark_rejected_in_transaction(
    transaction: &Transaction<'_>,
    candidate_request_id: Uuid,
    reason: &str,
    gate_execution_id: Option<ExecutionId>,
) -> Result<DagNodeCandidateRecord, DagNodeCandidateStoreError> {
    if reason.is_empty()
        || reason.len() > MAX_ACCEPTANCE_REASON_BYTES
        || gate_execution_id.is_some_and(|id| id.into_uuid().is_nil())
    {
        return Err(DagNodeCandidateStoreError::InvalidInput);
    }
    let existing = get_by_request_id(transaction, candidate_request_id)?
        .ok_or(DagNodeCandidateStoreError::NotFound)?;
    if existing.acceptance_state == DagNodeCandidateAcceptanceState::Verified {
        return Err(DagNodeCandidateStoreError::IdentityConflict);
    }
    let execution_bytes = gate_execution_id.map(|id| id.into_uuid().into_bytes());
    let updated = transaction.execute(
        "UPDATE dag_node_candidates
            SET acceptance_state = 2,
                acceptance_reason = ?2,
                gate_execution_id = COALESCE(?3, gate_execution_id)
          WHERE candidate_request_id = ?1 AND acceptance_state != 1",
        params![
            candidate_request_id.as_bytes(),
            reason,
            execution_bytes.as_ref().map(<[u8; 16]>::as_slice),
        ],
    )?;
    if updated != 1 {
        return Err(DagNodeCandidateStoreError::IdentityConflict);
    }
    get_by_request_id(transaction, candidate_request_id)?.ok_or(
        DagNodeCandidateStoreError::CorruptRecord("dag_node_candidates.reject"),
    )
}

pub(crate) fn mark_verified_in_transaction(
    transaction: &Transaction<'_>,
    candidate_request_id: Uuid,
    gate_execution_id: ExecutionId,
    completion_request_id: Uuid,
    accepted_at: TimestampMillis,
) -> Result<DagNodeCandidateRecord, DagNodeCandidateStoreError> {
    if gate_execution_id.into_uuid().is_nil() || completion_request_id.is_nil() {
        return Err(DagNodeCandidateStoreError::InvalidInput);
    }
    let existing = get_by_request_id(transaction, candidate_request_id)?
        .ok_or(DagNodeCandidateStoreError::NotFound)?;
    if !existing.write_scope_confined || accepted_at.get() < existing.sealed_at.get() {
        return Err(DagNodeCandidateStoreError::IdentityConflict);
    }
    if existing.acceptance_state == DagNodeCandidateAcceptanceState::Verified {
        return if existing.gate_execution_id == Some(gate_execution_id)
            && existing.completion_request_id == Some(completion_request_id)
            && existing.accepted_at == Some(accepted_at)
        {
            Ok(existing)
        } else {
            Err(DagNodeCandidateStoreError::IdentityConflict)
        };
    }

    let updated = transaction.execute(
        "UPDATE dag_node_candidates
            SET acceptance_state = 1,
                acceptance_reason = NULL,
                gate_execution_id = ?2,
                completion_request_id = ?3,
                accepted_at_ms = ?4
          WHERE candidate_request_id = ?1
            AND write_scope_confined = 1
            AND acceptance_state != 1",
        params![
            candidate_request_id.as_bytes(),
            gate_execution_id.into_uuid().as_bytes(),
            completion_request_id.as_bytes(),
            accepted_at.get(),
        ],
    )?;
    if updated != 1 {
        return Err(DagNodeCandidateStoreError::IdentityConflict);
    }
    get_by_request_id(transaction, candidate_request_id)?.ok_or(
        DagNodeCandidateStoreError::CorruptRecord("dag_node_candidates.verify"),
    )
}

fn candidate_matches_write(
    existing: &DagNodeCandidateRecord,
    write: &DagNodeCandidateWrite,
) -> bool {
    existing.request_digest == write.request_digest
        && existing.workspace_id == write.workspace_id
        && existing.workspace_revision == write.workspace_revision
        && existing.activity_id == write.activity_id
        && existing.goal_id == write.goal_id
        && existing.goal_created_at == write.goal_created_at
        && existing.goal_revision == write.goal_revision
        && existing.dag_revision == write.dag_revision
        && existing.node_id == write.node_id
        && existing.node_created_at == write.node_created_at
        && existing.expected_node_revision == write.expected_node_revision
        && existing.provider_snapshot_id == write.provider_snapshot_id
        && existing.input_commit_oid == write.input_commit_oid
        && existing.input_tree_blake3 == write.input_tree_blake3
        && existing.input_file_count == write.input_file_count
        && existing.candidate_commit_oid == write.candidate_commit_oid
        && existing.candidate_tree_blake3 == write.candidate_tree_blake3
        && existing.candidate_file_count == write.candidate_file_count
        && existing.sealed_at == write.sealed_at
        && existing.write_scope_confined == write.write_scope_confined
        && existing.violation_path == write.violation_path
}

#[allow(clippy::too_many_lines)]
fn decode_candidate(row: &Row<'_>) -> rusqlite::Result<DagNodeCandidateRecord> {
    let candidate_request_id = decode_uuid(row.get::<_, Vec<u8>>(0)?, "candidate_request_id")?;
    let request_digest = decode_digest(row.get::<_, Vec<u8>>(1)?, "request_digest")?;
    let workspace_id =
        WorkspaceId::from_uuid(decode_uuid(row.get::<_, Vec<u8>>(2)?, "workspace_id")?);
    let workspace_revision = WorkspaceRevision::new(row.get(3)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Integer,
            "invalid workspace_revision".into(),
        )
    })?;
    let activity_id = ActivityId::from_uuid(decode_uuid(row.get::<_, Vec<u8>>(4)?, "activity_id")?);
    let goal_id = GoalId::from_uuid(decode_uuid(row.get::<_, Vec<u8>>(5)?, "goal_id")?);
    let goal_created_at = TimestampMillis::new(row.get(6)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Integer,
            "invalid goal_created_at_ms".into(),
        )
    })?;
    let goal_revision = GoalRevision::new(row.get(7)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            7,
            rusqlite::types::Type::Integer,
            "invalid goal_revision".into(),
        )
    })?;
    let dag_revision = DagRevisionNumber::new(row.get(8)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Integer,
            "invalid dag_revision".into(),
        )
    })?;
    let node_id = DagNodeId::from_uuid(decode_uuid(row.get::<_, Vec<u8>>(9)?, "node_id")?);
    let node_created_at = TimestampMillis::new(row.get(10)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Integer,
            "invalid node_created_at_ms".into(),
        )
    })?;
    let expected_node_revision = DagNodeRevision::new(row.get(11)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            11,
            rusqlite::types::Type::Integer,
            "invalid expected_node_revision".into(),
        )
    })?;
    let provider_snapshot_id = row
        .get::<_, Option<Vec<u8>>>(12)?
        .map(|bytes| decode_uuid(bytes, "provider_snapshot_id"))
        .transpose()?;
    let input_commit_oid: String = row.get(13)?;
    let input_tree_blake3: String = row.get(14)?;
    let input_file_count = u64::try_from(row.get::<_, i64>(15)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            15,
            rusqlite::types::Type::Integer,
            "invalid input_file_count".into(),
        )
    })?;
    let candidate_commit_oid: String = row.get(16)?;
    let candidate_tree_blake3: String = row.get(17)?;
    let candidate_file_count = u64::try_from(row.get::<_, i64>(18)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            18,
            rusqlite::types::Type::Integer,
            "invalid candidate_file_count".into(),
        )
    })?;
    let sealed_at = TimestampMillis::new(row.get(19)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            19,
            rusqlite::types::Type::Integer,
            "invalid sealed_at_ms".into(),
        )
    })?;
    let write_scope_confined = match row.get::<_, i64>(20)? {
        0 => false,
        1 => true,
        _ => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                20,
                rusqlite::types::Type::Integer,
                "invalid write_scope_confined".into(),
            ));
        }
    };
    let violation_path: Option<String> = row.get(21)?;
    let acceptance_state = match row.get::<_, i64>(22)? {
        0 => DagNodeCandidateAcceptanceState::PendingVerification,
        1 => DagNodeCandidateAcceptanceState::Verified,
        2 => DagNodeCandidateAcceptanceState::Rejected,
        _ => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                22,
                rusqlite::types::Type::Integer,
                "invalid acceptance_state".into(),
            ));
        }
    };
    let acceptance_reason: Option<String> = row.get(23)?;
    let gate_execution_id = row
        .get::<_, Option<Vec<u8>>>(24)?
        .map(|bytes| decode_uuid(bytes, "gate_execution_id").map(ExecutionId::from_uuid))
        .transpose()?;
    let completion_request_id = row
        .get::<_, Option<Vec<u8>>>(25)?
        .map(|bytes| decode_uuid(bytes, "completion_request_id"))
        .transpose()?;
    let accepted_at = row
        .get::<_, Option<i64>>(26)?
        .map(|raw| {
            TimestampMillis::new(raw).map_err(|_| {
                rusqlite::Error::FromSqlConversionFailure(
                    26,
                    rusqlite::types::Type::Integer,
                    "invalid accepted_at_ms".into(),
                )
            })
        })
        .transpose()?;

    Ok(DagNodeCandidateRecord {
        candidate_request_id,
        request_digest,
        workspace_id,
        workspace_revision,
        activity_id,
        goal_id,
        goal_created_at,
        goal_revision,
        dag_revision,
        node_id,
        node_created_at,
        expected_node_revision,
        provider_snapshot_id,
        input_commit_oid,
        input_tree_blake3,
        input_file_count,
        candidate_commit_oid,
        candidate_tree_blake3,
        candidate_file_count,
        sealed_at,
        write_scope_confined,
        violation_path,
        acceptance_state,
        acceptance_reason,
        gate_execution_id,
        completion_request_id,
        accepted_at,
    })
}

fn decode_verification_binding(
    row: &Row<'_>,
) -> rusqlite::Result<DagNodeCandidateVerificationBinding> {
    let execution_id =
        ExecutionId::from_uuid(decode_uuid(row.get::<_, Vec<u8>>(0)?, "execution_id")?);
    let candidate_request_id = decode_uuid(row.get::<_, Vec<u8>>(1)?, "candidate_request_id")?;
    let verification_input_id = VerificationInputId::from_uuid(decode_uuid(
        row.get::<_, Vec<u8>>(2)?,
        "verification_input_id",
    )?);
    let verification_input_fingerprint: String = row.get(3)?;
    let candidate_commit_oid: String = row.get(4)?;
    let candidate_tree_blake3: String = row.get(5)?;
    let candidate_file_count = u64::try_from(row.get::<_, i64>(6)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Integer,
            "invalid candidate_file_count".into(),
        )
    })?;
    let bound_at = TimestampMillis::new(row.get(7)?).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            7,
            rusqlite::types::Type::Integer,
            "invalid bound_at_ms".into(),
        )
    })?;
    Ok(DagNodeCandidateVerificationBinding {
        execution_id,
        candidate_request_id,
        verification_input_id,
        verification_input_fingerprint,
        candidate_commit_oid,
        candidate_tree_blake3,
        candidate_file_count,
        bound_at,
    })
}

fn decode_uuid(bytes: Vec<u8>, label: &'static str) -> rusqlite::Result<Uuid> {
    let fixed: [u8; ID_BYTES] = bytes.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, label.into())
    })?;
    Ok(Uuid::from_bytes(fixed))
}

fn decode_digest(bytes: Vec<u8>, label: &'static str) -> rusqlite::Result<[u8; DIGEST_BYTES]> {
    bytes.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, label.into())
    })
}

fn valid_commit_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_tree_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_verification_input_fingerprint(value: &str) -> bool {
    value
        .strip_prefix("blake3-256:")
        .is_some_and(valid_tree_digest)
}

fn normalize_sql(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}
