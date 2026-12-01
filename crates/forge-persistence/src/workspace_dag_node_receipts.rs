//! Durable request, attempt, and node-workspace handoff receipts for DAG completion.

use forge_domain::{
    ActivityId, DagNodeId, DagNodeRevision, DagRevisionNumber, ExecutionId, GoalId, GoalRevision,
    TimestampMillis, WorkspaceId, WorkspaceRevision,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use thiserror::Error;
use uuid::Uuid;

const DIGEST_BYTES: usize = 32;
const ID_BYTES: usize = 16;

const EXPECTED_RECEIPT_TABLE_SQL: &str = "CREATE TABLE dag_node_completion_receipts (
    request_id BLOB PRIMARY KEY NOT NULL CHECK(length(request_id) = 16 AND request_id != zeroblob(16)),
    request_digest BLOB NOT NULL CHECK(length(request_digest) = 32),
    workspace_id BLOB NOT NULL CHECK(length(workspace_id) = 16),
    workspace_revision INTEGER NOT NULL CHECK(workspace_revision >= 1),
    activity_id BLOB NOT NULL CHECK(length(activity_id) = 16),
    goal_id BLOB NOT NULL CHECK(length(goal_id) = 16),
    goal_revision INTEGER NOT NULL CHECK(goal_revision >= 1),
    dag_revision INTEGER NOT NULL CHECK(dag_revision >= 1),
    node_id BLOB NOT NULL CHECK(length(node_id) = 16),
    expected_node_revision INTEGER NOT NULL CHECK(expected_node_revision >= 1),
    execution_id BLOB CHECK(execution_id IS NULL OR (length(execution_id) = 16 AND execution_id != zeroblob(16))),
    provider_snapshot_id BLOB CHECK(provider_snapshot_id IS NULL OR (length(provider_snapshot_id) = 16 AND provider_snapshot_id != zeroblob(16))),
    state INTEGER NOT NULL CHECK(state IN (0, 1)),
    completed_node_revision INTEGER CHECK(completed_node_revision IS NULL OR completed_node_revision > expected_node_revision),
    observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms >= 0),
    input_commit_oid TEXT NOT NULL CHECK(length(input_commit_oid) IN (40, 64)),
    input_tree_blake3 TEXT NOT NULL CHECK(length(input_tree_blake3) = 64),
    input_file_count INTEGER NOT NULL CHECK(input_file_count >= 0),
    output_commit_oid TEXT CHECK(output_commit_oid IS NULL OR length(output_commit_oid) IN (40, 64)),
    output_tree_blake3 TEXT CHECK(output_tree_blake3 IS NULL OR length(output_tree_blake3) = 64),
    output_file_count INTEGER CHECK(output_file_count IS NULL OR output_file_count >= 0),
    completed_at_ms INTEGER CHECK(completed_at_ms IS NULL OR completed_at_ms >= observed_at_ms),
    goal_created_at_ms INTEGER NOT NULL CHECK(goal_created_at_ms >= 0 AND goal_created_at_ms <= observed_at_ms),
    UNIQUE(goal_id, goal_created_at_ms, dag_revision, node_id, expected_node_revision),
    UNIQUE(execution_id),
    CHECK((state = 0 AND completed_node_revision IS NULL AND output_commit_oid IS NULL AND output_tree_blake3 IS NULL AND output_file_count IS NULL AND completed_at_ms IS NULL)
       OR (state = 1 AND completed_node_revision IS NOT NULL AND output_commit_oid IS NOT NULL AND output_tree_blake3 IS NOT NULL AND output_file_count IS NOT NULL AND completed_at_ms IS NOT NULL))
)";
const EXPECTED_RECEIPT_INDEX_SQL: &str = "CREATE INDEX dag_node_completion_receipts_scope_idx ON dag_node_completion_receipts(workspace_id, activity_id, goal_id, goal_created_at_ms, dag_revision, node_id, expected_node_revision)";
const SELECT_RECEIPT_SQL: &str =
    "SELECT request_id, request_digest, workspace_id, workspace_revision,
       activity_id, goal_id, goal_revision, dag_revision, node_id,
       expected_node_revision, execution_id, provider_snapshot_id, state,
       completed_node_revision, observed_at_ms, input_commit_oid,
       input_tree_blake3, input_file_count, output_commit_oid,
       output_tree_blake3, output_file_count, completed_at_ms, goal_created_at_ms
  FROM dag_node_completion_receipts WHERE request_id = ?1";

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DagNodeCompletionReceiptState {
    Pending,
    Sealed,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCompletionReceiptWrite {
    request_id: Uuid,
    request_digest: [u8; DIGEST_BYTES],
    goal_created_at: TimestampMillis,
    workspace_revision: WorkspaceRevision,
    execution_id: Option<ExecutionId>,
    provider_snapshot_id: Option<Uuid>,
    input_commit_oid: String,
    input_tree_blake3: String,
    input_file_count: u64,
    observed_at: TimestampMillis,
}

impl DagNodeCompletionReceiptWrite {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        request_id: Uuid,
        request_digest: [u8; DIGEST_BYTES],
        goal_created_at: TimestampMillis,
        workspace_revision: WorkspaceRevision,
        execution_id: Option<ExecutionId>,
        provider_snapshot_id: Option<Uuid>,
        input_commit_oid: String,
        input_tree_blake3: String,
        input_file_count: u64,
        observed_at: TimestampMillis,
    ) -> Result<Self, DagNodeCompletionReceiptStoreError> {
        if request_id.is_nil()
            || goal_created_at.get() > observed_at.get()
            || execution_id.is_some_and(|value| value.into_uuid().is_nil())
            || provider_snapshot_id.is_some_and(|value| value.is_nil())
            || !valid_commit_oid(&input_commit_oid)
            || !valid_tree_digest(&input_tree_blake3)
            || i64::try_from(input_file_count).is_err()
        {
            return Err(DagNodeCompletionReceiptStoreError::InvalidInput);
        }
        Ok(Self {
            request_id,
            request_digest,
            goal_created_at,
            workspace_revision,
            execution_id,
            provider_snapshot_id,
            input_commit_oid,
            input_tree_blake3,
            input_file_count,
            observed_at,
        })
    }

    pub const fn request_id(&self) -> Uuid {
        self.request_id
    }

    pub const fn request_digest(&self) -> &[u8; DIGEST_BYTES] {
        &self.request_digest
    }

    pub const fn goal_created_at(&self) -> TimestampMillis {
        self.goal_created_at
    }

    pub const fn workspace_revision(&self) -> WorkspaceRevision {
        self.workspace_revision
    }

    pub const fn execution_id(&self) -> Option<ExecutionId> {
        self.execution_id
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

    pub const fn observed_at(&self) -> TimestampMillis {
        self.observed_at
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCompletionHandoff {
    input_commit_oid: String,
    input_tree_blake3: String,
    input_file_count: u64,
    output_commit_oid: String,
    output_tree_blake3: String,
    output_file_count: u64,
    completed_at: TimestampMillis,
}

impl DagNodeCompletionHandoff {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        input_commit_oid: String,
        input_tree_blake3: String,
        input_file_count: u64,
        output_commit_oid: String,
        output_tree_blake3: String,
        output_file_count: u64,
        completed_at: TimestampMillis,
    ) -> Result<Self, DagNodeCompletionReceiptStoreError> {
        if !valid_commit_oid(&input_commit_oid)
            || !valid_tree_digest(&input_tree_blake3)
            || i64::try_from(input_file_count).is_err()
            || !valid_commit_oid(&output_commit_oid)
            || !valid_tree_digest(&output_tree_blake3)
            || i64::try_from(output_file_count).is_err()
        {
            return Err(DagNodeCompletionReceiptStoreError::InvalidInput);
        }
        Ok(Self {
            input_commit_oid,
            input_tree_blake3,
            input_file_count,
            output_commit_oid,
            output_tree_blake3,
            output_file_count,
            completed_at,
        })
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

    pub fn output_commit_oid(&self) -> &str {
        &self.output_commit_oid
    }

    pub fn output_tree_blake3(&self) -> &str {
        &self.output_tree_blake3
    }

    pub const fn output_file_count(&self) -> u64 {
        self.output_file_count
    }

    pub const fn completed_at(&self) -> TimestampMillis {
        self.completed_at
    }
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNodeCompletionReceipt {
    request_id: Uuid,
    request_digest: [u8; DIGEST_BYTES],
    workspace_id: WorkspaceId,
    workspace_revision: WorkspaceRevision,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    expected_node_revision: DagNodeRevision,
    execution_id: Option<ExecutionId>,
    provider_snapshot_id: Option<Uuid>,
    state: DagNodeCompletionReceiptState,
    completed_node_revision: Option<DagNodeRevision>,
    observed_at: TimestampMillis,
    input_commit_oid: String,
    input_tree_blake3: String,
    input_file_count: u64,
    output_commit_oid: Option<String>,
    output_tree_blake3: Option<String>,
    output_file_count: Option<u64>,
    completed_at: Option<TimestampMillis>,
}

impl DagNodeCompletionReceipt {
    pub const fn request_id(&self) -> Uuid {
        self.request_id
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

    pub const fn expected_node_revision(&self) -> DagNodeRevision {
        self.expected_node_revision
    }

    pub const fn execution_id(&self) -> Option<ExecutionId> {
        self.execution_id
    }

    pub const fn provider_snapshot_id(&self) -> Option<Uuid> {
        self.provider_snapshot_id
    }

    pub const fn state(&self) -> DagNodeCompletionReceiptState {
        self.state
    }

    pub const fn completed_node_revision(&self) -> Option<DagNodeRevision> {
        self.completed_node_revision
    }

    pub const fn observed_at(&self) -> TimestampMillis {
        self.observed_at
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

    pub fn output_commit_oid(&self) -> Option<&str> {
        self.output_commit_oid.as_deref()
    }

    pub fn output_tree_blake3(&self) -> Option<&str> {
        self.output_tree_blake3.as_deref()
    }

    pub const fn output_file_count(&self) -> Option<u64> {
        self.output_file_count
    }

    pub const fn completed_at(&self) -> Option<TimestampMillis> {
        self.completed_at
    }
}

#[derive(Debug, Error)]
pub enum DagNodeCompletionReceiptStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("DAG node completion receipt input is invalid")]
    InvalidInput,
    #[error("DAG node completion request identity conflicts with its durable receipt")]
    IdentityConflict,
    #[error("DAG node completion request has no pending receipt")]
    PendingReceiptMissing,
    #[error("DAG node completion receipt record is corrupt: {0}")]
    CorruptRecord(&'static str),
}

pub(crate) fn create_schema(connection: &Connection) -> Result<(), rusqlite::Error> {
    connection.execute_batch(EXPECTED_RECEIPT_TABLE_SQL)?;
    connection.execute_batch(EXPECTED_RECEIPT_INDEX_SQL)
}

pub(crate) fn schema_objects() -> [(&'static str, &'static str); 2] {
    [
        ("table", "dag_node_completion_receipts"),
        ("index", "dag_node_completion_receipts_scope_idx"),
    ]
}

pub(crate) fn validate_schema(
    connection: &Connection,
) -> Result<(), DagNodeCompletionReceiptStoreError> {
    for (kind, name, expected) in [
        (
            "table",
            "dag_node_completion_receipts",
            EXPECTED_RECEIPT_TABLE_SQL,
        ),
        (
            "index",
            "dag_node_completion_receipts_scope_idx",
            EXPECTED_RECEIPT_INDEX_SQL,
        ),
    ] {
        let actual: Option<String> = connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
                params![kind, name],
                |row| row.get(0),
            )
            .optional()?;
        if actual.as_deref().map(normalize_sql) != Some(normalize_sql(expected)) {
            return Err(DagNodeCompletionReceiptStoreError::CorruptRecord(
                "schema_shape",
            ));
        }
    }
    Ok(())
}

pub(crate) fn get(
    connection: &Connection,
    request_id: Uuid,
) -> Result<Option<DagNodeCompletionReceipt>, DagNodeCompletionReceiptStoreError> {
    connection
        .query_row(
            SELECT_RECEIPT_SQL,
            params![request_id.as_bytes()],
            decode_receipt,
        )
        .optional()
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn begin_in_transaction(
    transaction: &Transaction<'_>,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    expected_node_revision: DagNodeRevision,
    write: &DagNodeCompletionReceiptWrite,
) -> Result<DagNodeCompletionReceipt, DagNodeCompletionReceiptStoreError> {
    if write.goal_created_at != goal_created_at {
        return Err(DagNodeCompletionReceiptStoreError::IdentityConflict);
    }
    if let Some(existing) = get(transaction, write.request_id)? {
        return if receipt_matches_request(
            &existing,
            workspace_id,
            activity_id,
            goal_id,
            goal_created_at,
            goal_revision,
            dag_revision,
            node_id,
            expected_node_revision,
            write,
        ) {
            Ok(existing)
        } else {
            Err(DagNodeCompletionReceiptStoreError::IdentityConflict)
        };
    }

    let request_id = write.request_id.as_bytes();
    let request_digest = write.request_digest.as_slice();
    let workspace_id_bytes = workspace_id.into_uuid().into_bytes();
    let activity_id_bytes = activity_id.into_uuid().into_bytes();
    let goal_id_bytes = goal_id.into_uuid().into_bytes();
    let node_id_bytes = node_id.into_uuid().into_bytes();
    let execution_id = write
        .execution_id
        .map(|value| value.into_uuid().into_bytes());
    let provider_snapshot_id = write.provider_snapshot_id.map(Uuid::into_bytes);
    let input_file_count = i64::try_from(write.input_file_count)
        .map_err(|_| DagNodeCompletionReceiptStoreError::InvalidInput)?;
    let duplicate_generation: bool = transaction.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM dag_node_completion_receipts
              WHERE goal_id = ?1 AND goal_created_at_ms = ?2 AND dag_revision = ?3
                AND node_id = ?4 AND expected_node_revision = ?5
         )",
        params![
            goal_id_bytes.as_slice(),
            goal_created_at.get(),
            dag_revision.get(),
            node_id_bytes.as_slice(),
            expected_node_revision.get(),
        ],
        |row| row.get(0),
    )?;
    if duplicate_generation {
        return Err(DagNodeCompletionReceiptStoreError::IdentityConflict);
    }

    transaction.execute(
        "INSERT INTO dag_node_completion_receipts (
             request_id, request_digest, workspace_id, workspace_revision,
             activity_id, goal_id, goal_revision, dag_revision, node_id,
             expected_node_revision, execution_id, provider_snapshot_id, state,
             completed_node_revision, observed_at_ms, input_commit_oid,
             input_tree_blake3, input_file_count, output_commit_oid,
             output_tree_blake3, output_file_count, completed_at_ms,
             goal_created_at_ms
         ) VALUES (
             ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
             0, NULL, ?13, ?14, ?15, ?16, NULL, NULL, NULL, NULL, ?17
         )",
        params![
            request_id.as_slice(),
            request_digest,
            workspace_id_bytes.as_slice(),
            write.workspace_revision.get(),
            activity_id_bytes.as_slice(),
            goal_id_bytes.as_slice(),
            goal_revision.get(),
            dag_revision.get(),
            node_id_bytes.as_slice(),
            expected_node_revision.get(),
            execution_id.as_ref().map(<[u8; 16]>::as_slice),
            provider_snapshot_id.as_ref().map(<[u8; 16]>::as_slice),
            write.observed_at.get(),
            write.input_commit_oid,
            write.input_tree_blake3,
            input_file_count,
            goal_created_at.get(),
        ],
    )?;
    get(transaction, write.request_id)?.ok_or(DagNodeCompletionReceiptStoreError::CorruptRecord(
        "dag_node_completion_receipts.insert",
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_in_transaction(
    transaction: &Transaction<'_>,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    expected_node_revision: DagNodeRevision,
    completed_node_revision: DagNodeRevision,
    write: &DagNodeCompletionReceiptWrite,
    handoff: &DagNodeCompletionHandoff,
) -> Result<DagNodeCompletionReceipt, DagNodeCompletionReceiptStoreError> {
    let existing = get(transaction, write.request_id)?
        .ok_or(DagNodeCompletionReceiptStoreError::PendingReceiptMissing)?;
    if !receipt_matches_request(
        &existing,
        workspace_id,
        activity_id,
        goal_id,
        goal_created_at,
        goal_revision,
        dag_revision,
        node_id,
        expected_node_revision,
        write,
    ) || handoff.input_commit_oid != existing.input_commit_oid
        || handoff.input_tree_blake3 != existing.input_tree_blake3
        || handoff.input_file_count != existing.input_file_count
        || handoff.completed_at != write.observed_at
        || completed_node_revision.get() <= expected_node_revision.get()
    {
        return Err(DagNodeCompletionReceiptStoreError::IdentityConflict);
    }
    if existing.state == DagNodeCompletionReceiptState::Sealed {
        return if existing.completed_node_revision == Some(completed_node_revision)
            && existing.output_commit_oid.as_deref() == Some(&handoff.output_commit_oid)
            && existing.output_tree_blake3.as_deref() == Some(&handoff.output_tree_blake3)
            && existing.output_file_count == Some(handoff.output_file_count)
        {
            Ok(existing)
        } else {
            Err(DagNodeCompletionReceiptStoreError::IdentityConflict)
        };
    }

    let output_file_count = i64::try_from(handoff.output_file_count)
        .map_err(|_| DagNodeCompletionReceiptStoreError::InvalidInput)?;
    let updated = transaction.execute(
        "UPDATE dag_node_completion_receipts
            SET state = 1, completed_node_revision = ?2,
                output_commit_oid = ?3, output_tree_blake3 = ?4,
                output_file_count = ?5, completed_at_ms = ?6
          WHERE request_id = ?1 AND request_digest = ?7 AND state = 0
            AND goal_created_at_ms = ?8",
        params![
            write.request_id.as_bytes(),
            completed_node_revision.get(),
            handoff.output_commit_oid,
            handoff.output_tree_blake3,
            output_file_count,
            handoff.completed_at.get(),
            write.request_digest.as_slice(),
            goal_created_at.get(),
        ],
    )?;
    if updated != 1 {
        return Err(DagNodeCompletionReceiptStoreError::IdentityConflict);
    }
    get(transaction, write.request_id)?.ok_or(DagNodeCompletionReceiptStoreError::CorruptRecord(
        "dag_node_completion_receipts.seal",
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn receipt_matches_request(
    receipt: &DagNodeCompletionReceipt,
    workspace_id: WorkspaceId,
    activity_id: ActivityId,
    goal_id: GoalId,
    goal_created_at: TimestampMillis,
    goal_revision: GoalRevision,
    dag_revision: DagRevisionNumber,
    node_id: DagNodeId,
    expected_node_revision: DagNodeRevision,
    write: &DagNodeCompletionReceiptWrite,
) -> bool {
    receipt.request_digest == write.request_digest
        && receipt.workspace_id == workspace_id
        && receipt.workspace_revision == write.workspace_revision
        && receipt.activity_id == activity_id
        && receipt.goal_id == goal_id
        && receipt.goal_created_at == goal_created_at
        && write.goal_created_at == goal_created_at
        && receipt.goal_revision == goal_revision
        && receipt.dag_revision == dag_revision
        && receipt.node_id == node_id
        && receipt.expected_node_revision == expected_node_revision
        && receipt.execution_id == write.execution_id
        && receipt.provider_snapshot_id == write.provider_snapshot_id
        && receipt.observed_at == write.observed_at
        && receipt.input_commit_oid == write.input_commit_oid
        && receipt.input_tree_blake3 == write.input_tree_blake3
        && receipt.input_file_count == write.input_file_count
}

fn decode_receipt(row: &Row<'_>) -> Result<DagNodeCompletionReceipt, rusqlite::Error> {
    let request_id = decode_uuid("request_id", &row.get::<_, Vec<u8>>(0)?)?;
    let request_digest = decode_digest("request_digest", row.get(1)?)?;
    let workspace_id =
        WorkspaceId::from_uuid(decode_uuid("workspace_id", &row.get::<_, Vec<u8>>(2)?)?);
    let workspace_revision = decode_workspace_revision(row.get(3)?)?;
    let activity_id =
        ActivityId::from_uuid(decode_uuid("activity_id", &row.get::<_, Vec<u8>>(4)?)?);
    let goal_id = GoalId::from_uuid(decode_uuid("goal_id", &row.get::<_, Vec<u8>>(5)?)?);
    let goal_revision = decode_goal_revision(row.get(6)?)?;
    let dag_revision = decode_dag_revision(row.get(7)?)?;
    let node_id = DagNodeId::from_uuid(decode_uuid("node_id", &row.get::<_, Vec<u8>>(8)?)?);
    let expected_node_revision = decode_node_revision(row.get(9)?)?;
    let execution_id = row
        .get::<_, Option<Vec<u8>>>(10)?
        .map(|value| decode_uuid("execution_id", &value).map(ExecutionId::from_uuid))
        .transpose()?;
    let provider_snapshot_id = row
        .get::<_, Option<Vec<u8>>>(11)?
        .map(|value| decode_uuid("provider_snapshot_id", &value))
        .transpose()?;
    let state = match row.get::<_, i64>(12)? {
        0 => DagNodeCompletionReceiptState::Pending,
        1 => DagNodeCompletionReceiptState::Sealed,
        _ => return Err(corrupt("state")),
    };
    let completed_node_revision = row
        .get::<_, Option<i64>>(13)?
        .map(decode_node_revision)
        .transpose()?;
    let observed_at = decode_timestamp("observed_at_ms", row.get(14)?)?;
    let input_commit_oid: String = row.get(15)?;
    let input_tree_blake3: String = row.get(16)?;
    let input_file_count = decode_u64("input_file_count", row.get(17)?)?;
    let output_commit_oid: Option<String> = row.get(18)?;
    let output_tree_blake3: Option<String> = row.get(19)?;
    let output_file_count = row
        .get::<_, Option<i64>>(20)?
        .map(|value| decode_u64("output_file_count", value))
        .transpose()?;
    let completed_at = row
        .get::<_, Option<i64>>(21)?
        .map(|value| decode_timestamp("completed_at_ms", value))
        .transpose()?;
    let goal_created_at = decode_timestamp("goal_created_at_ms", row.get(22)?)?;
    let sealed_fields_present = completed_node_revision.is_some()
        && output_commit_oid.is_some()
        && output_tree_blake3.is_some()
        && output_file_count.is_some()
        && completed_at.is_some();
    let no_sealed_fields = completed_node_revision.is_none()
        && output_commit_oid.is_none()
        && output_tree_blake3.is_none()
        && output_file_count.is_none()
        && completed_at.is_none();
    if !valid_commit_oid(&input_commit_oid)
        || !valid_tree_digest(&input_tree_blake3)
        || goal_created_at.get() > observed_at.get()
        || (state == DagNodeCompletionReceiptState::Pending && !no_sealed_fields)
        || (state == DagNodeCompletionReceiptState::Sealed && !sealed_fields_present)
    {
        return Err(corrupt("handoff"));
    }
    Ok(DagNodeCompletionReceipt {
        request_id,
        request_digest,
        workspace_id,
        workspace_revision,
        activity_id,
        goal_id,
        goal_created_at,
        goal_revision,
        dag_revision,
        node_id,
        expected_node_revision,
        execution_id,
        provider_snapshot_id,
        state,
        completed_node_revision,
        observed_at,
        input_commit_oid,
        input_tree_blake3,
        input_file_count,
        output_commit_oid,
        output_tree_blake3,
        output_file_count,
        completed_at,
    })
}

fn decode_uuid(field: &'static str, bytes: &[u8]) -> Result<Uuid, rusqlite::Error> {
    if bytes.len() != ID_BYTES {
        return Err(corrupt(field));
    }
    Uuid::from_slice(bytes).map_err(|_| corrupt(field))
}

fn decode_digest(
    field: &'static str,
    bytes: Vec<u8>,
) -> Result<[u8; DIGEST_BYTES], rusqlite::Error> {
    bytes.try_into().map_err(|_| corrupt(field))
}

fn decode_workspace_revision(value: i64) -> Result<WorkspaceRevision, rusqlite::Error> {
    WorkspaceRevision::new(value).map_err(|_| corrupt("workspace_revision"))
}

fn decode_goal_revision(value: i64) -> Result<GoalRevision, rusqlite::Error> {
    GoalRevision::new(value).map_err(|_| corrupt("goal_revision"))
}

fn decode_dag_revision(value: i64) -> Result<DagRevisionNumber, rusqlite::Error> {
    DagRevisionNumber::new(value).map_err(|_| corrupt("dag_revision"))
}

fn decode_node_revision(value: i64) -> Result<DagNodeRevision, rusqlite::Error> {
    DagNodeRevision::new(value).map_err(|_| corrupt("node_revision"))
}

fn decode_timestamp(field: &'static str, value: i64) -> Result<TimestampMillis, rusqlite::Error> {
    TimestampMillis::new(value).map_err(|_| corrupt(field))
}

fn decode_u64(field: &'static str, value: i64) -> Result<u64, rusqlite::Error> {
    u64::try_from(value).map_err(|_| corrupt(field))
}

fn corrupt(field: &'static str) -> rusqlite::Error {
    rusqlite::Error::InvalidColumnType(0, field.to_owned(), rusqlite::types::Type::Null)
}

fn valid_commit_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_tree_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn normalize_sql(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}
