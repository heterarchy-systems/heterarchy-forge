//! Schema of the retired semantic event stream.
//!
//! Nothing writes or reads these tables any more. Every Workspace database
//! still contains them, and opening one validates the exact object set.

use crate::schema_sql::normalize_sql_ignoring_case;
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

const EVENTS_SQL: &str = "CREATE TABLE semantic_events (sequence INTEGER PRIMARY KEY NOT NULL CHECK(sequence >= 1), workspace_id BLOB NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16 AND workspace_id != zeroblob(16)), event_kind TEXT NOT NULL CHECK(event_kind IN ('goal_created','goal_updated','goal_completed','dag_committed','node_transition','plan_published','execution_begun','execution_terminal','changeset_terminal','diff_terminal','verification_finalized')), subject_goal_id BLOB CHECK(subject_goal_id IS NULL OR (length(subject_goal_id) = 16 AND subject_goal_id != zeroblob(16))), subject_dag_revision INTEGER CHECK(subject_dag_revision IS NULL OR subject_dag_revision >= 1), subject_node_id BLOB CHECK(subject_node_id IS NULL OR (length(subject_node_id) = 16 AND subject_node_id != zeroblob(16))), subject_execution_id BLOB CHECK(subject_execution_id IS NULL OR (length(subject_execution_id) = 16 AND subject_execution_id != zeroblob(16))), subject_change_set_id BLOB CHECK(subject_change_set_id IS NULL OR (length(subject_change_set_id) = 16 AND subject_change_set_id != zeroblob(16))), subject_diff_id BLOB CHECK(subject_diff_id IS NULL OR (length(subject_diff_id) = 16 AND subject_diff_id != zeroblob(16))), subject_verification BLOB CHECK(subject_verification IS NULL OR (length(subject_verification) = 16 AND subject_verification != zeroblob(16))), revision INTEGER NOT NULL CHECK(revision >= 1), payload_digest BLOB(32) NOT NULL CHECK(length(payload_digest) = 32), observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms >= 0))";
const META_SQL: &str = "CREATE TABLE semantic_events_meta (workspace_id BLOB PRIMARY KEY NOT NULL REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16 AND workspace_id != zeroblob(16)), high_water_seq INTEGER NOT NULL CHECK(high_water_seq >= 0), retained_low INTEGER NOT NULL CHECK(retained_low >= 0))";
const WORKSPACE_SEQUENCE_INDEX_SQL: &str = "CREATE INDEX semantic_events_workspace_sequence_idx ON semantic_events(workspace_id, sequence)";

const OBJECTS: [(&str, &str, &str); 3] = [
    ("table", "semantic_events", EVENTS_SQL),
    ("table", "semantic_events_meta", META_SQL),
    (
        "index",
        "semantic_events_workspace_sequence_idx",
        WORKSPACE_SEQUENCE_INDEX_SQL,
    ),
];

pub(crate) fn create_schema(connection: &Connection) -> Result<(), SemanticEventError> {
    connection.execute_batch(EVENTS_SQL)?;
    connection.execute_batch(META_SQL)?;
    connection.execute_batch(WORKSPACE_SEQUENCE_INDEX_SQL)?;
    Ok(())
}

pub(crate) fn schema_objects() -> [(&'static str, &'static str); 3] {
    [
        ("table", "semantic_events"),
        ("table", "semantic_events_meta"),
        ("index", "semantic_events_workspace_sequence_idx"),
    ]
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), SemanticEventError> {
    for &(kind, name, expected_sql) in &OBJECTS {
        let sql_length: Option<i64> = connection
            .query_row(
                "SELECT length(CAST(sql AS BLOB)) FROM sqlite_schema WHERE type = ?1 AND name = ?2",
                params![kind, name],
                |row| row.get(0),
            )
            .optional()?;
        if sql_length.is_none() {
            return Err(SemanticEventError::DamagedSchema(name));
        }
        let actual: String = connection.query_row(
            "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
            params![kind, name],
            |row| row.get(0),
        )?;
        if normalize_sql_ignoring_case(&actual) != normalize_sql_ignoring_case(expected_sql) {
            return Err(SemanticEventError::DamagedSchema(name));
        }
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum SemanticEventError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("semantic event schema object is damaged: {0}")]
    DamagedSchema(&'static str),
}
