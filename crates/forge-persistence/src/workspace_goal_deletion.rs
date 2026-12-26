//! Schema of the retired Goal-deletion cleanup journal.
//!
//! Opening a Workspace database validates the exact object set, so the table
//! stays although nothing writes it. The Agent-operations freeze still reads it.

use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

use crate::schema_sql::normalize_sql;

const EXPECTED_GOAL_DELETION_JOURNAL_TABLE_SQL: &str = "CREATE TABLE goal_deletion_cleanup_journal (cleanup_id BLOB NOT NULL CHECK(length(cleanup_id) = 16), ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 0 AND 4095), workspace_id BLOB NOT NULL CHECK(length(workspace_id) = 16), activity_id BLOB NOT NULL CHECK(length(activity_id) = 16), goal_id BLOB NOT NULL CHECK(length(goal_id) = 16), goal_created_at_ms INTEGER NOT NULL CHECK(goal_created_at_ms >= 0), expected_goal_revision INTEGER NOT NULL CHECK(expected_goal_revision >= 1), expected_dag_head_revision INTEGER CHECK(expected_dag_head_revision IS NULL OR expected_dag_head_revision >= 1), target_kind INTEGER NOT NULL CHECK(target_kind IN (0, 1)), root_fingerprint BLOB NOT NULL CHECK(length(root_fingerprint) = 16), artifact_kind INTEGER NOT NULL CHECK(artifact_kind BETWEEN 0 AND 7), artifact_id BLOB NOT NULL CHECK(length(artifact_id) = 16), relative_path BLOB CHECK(relative_path IS NULL OR length(relative_path) BETWEEN 1 AND 4096), expected_hash BLOB CHECK(expected_hash IS NULL OR length(expected_hash) BETWEEN 1 AND 32), expected_size INTEGER CHECK(expected_size IS NULL OR expected_size >= 0), requires_filesystem INTEGER NOT NULL CHECK(requires_filesystem IN (0, 1)), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), PRIMARY KEY(cleanup_id, ordinal))";
const EXPECTED_GOAL_DELETION_JOURNAL_INDEX_SQL: &str = "CREATE INDEX goal_deletion_cleanup_identity_idx ON goal_deletion_cleanup_journal(workspace_id, activity_id, goal_id, cleanup_id)";

const JOURNAL_TABLE: &str = "goal_deletion_cleanup_journal";
const JOURNAL_INDEX: &str = "goal_deletion_cleanup_identity_idx";
const MAX_SCHEMA_SQL_BYTES: i64 = 16 * 1024;
const MAX_SCHEMA_METADATA_ROWS: usize = 64;

#[derive(Debug, Error)]
pub enum GoalDeletionStoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("Goal deletion schema object is damaged: {0}")]
    DamagedSchema(&'static str),
}

pub(crate) fn create_schema(connection: &Connection) -> Result<(), GoalDeletionStoreError> {
    connection.execute_batch(EXPECTED_GOAL_DELETION_JOURNAL_TABLE_SQL)?;
    connection.execute_batch(EXPECTED_GOAL_DELETION_JOURNAL_INDEX_SQL)?;
    Ok(())
}

pub(crate) const fn schema_objects() -> [(&'static str, &'static str); 2] {
    [("table", JOURNAL_TABLE), ("index", JOURNAL_INDEX)]
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), GoalDeletionStoreError> {
    for (kind, name, expected) in [
        (
            "table",
            JOURNAL_TABLE,
            EXPECTED_GOAL_DELETION_JOURNAL_TABLE_SQL,
        ),
        (
            "index",
            JOURNAL_INDEX,
            EXPECTED_GOAL_DELETION_JOURNAL_INDEX_SQL,
        ),
    ] {
        let actual = read_schema_sql(connection, kind, name)?;
        if actual.as_deref().map(normalize_sql) != Some(normalize_sql(expected)) {
            return Err(GoalDeletionStoreError::DamagedSchema(name));
        }
    }
    validate_columns(
        connection,
        JOURNAL_TABLE,
        &[
            ("cleanup_id", "BLOB", 1, 1),
            ("ordinal", "INTEGER", 1, 2),
            ("workspace_id", "BLOB", 1, 0),
            ("activity_id", "BLOB", 1, 0),
            ("goal_id", "BLOB", 1, 0),
            ("goal_created_at_ms", "INTEGER", 1, 0),
            ("expected_goal_revision", "INTEGER", 1, 0),
            ("expected_dag_head_revision", "INTEGER", 0, 0),
            ("target_kind", "INTEGER", 1, 0),
            ("root_fingerprint", "BLOB", 1, 0),
            ("artifact_kind", "INTEGER", 1, 0),
            ("artifact_id", "BLOB", 1, 0),
            ("relative_path", "BLOB", 0, 0),
            ("expected_hash", "BLOB", 0, 0),
            ("expected_size", "INTEGER", 0, 0),
            ("requires_filesystem", "INTEGER", 1, 0),
            ("created_at_ms", "INTEGER", 1, 0),
        ],
    )
}

fn read_schema_sql(
    connection: &Connection,
    kind: &'static str,
    name: &'static str,
) -> Result<Option<String>, GoalDeletionStoreError> {
    let length: Option<i64> = connection
        .query_row(
            "SELECT length(CAST(sql AS BLOB)) FROM sqlite_schema
             WHERE type = ?1 AND name = ?2",
            params![kind, name],
            |row| row.get(0),
        )
        .optional()?;
    let Some(length) = length else {
        return Ok(None);
    };
    if !(0..=MAX_SCHEMA_SQL_BYTES).contains(&length) {
        return Err(GoalDeletionStoreError::DamagedSchema(name));
    }
    let actual: String = connection.query_row(
        "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
        params![kind, name],
        |row| row.get(0),
    )?;
    if i64::try_from(actual.len()).ok() != Some(length) {
        return Err(GoalDeletionStoreError::DamagedSchema(name));
    }
    Ok(Some(actual))
}

fn validate_columns(
    connection: &Connection,
    table: &'static str,
    expected: &[(&str, &str, i64, i64)],
) -> Result<(), GoalDeletionStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = statement.query([])?;
    let mut actual = Vec::new();
    while let Some(row) = rows.next()? {
        if actual.len() >= MAX_SCHEMA_METADATA_ROWS {
            return Err(GoalDeletionStoreError::DamagedSchema(table));
        }
        actual.push((
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(5)?,
        ));
    }
    if actual.len() != expected.len()
        || !actual.iter().zip(expected).all(
            |((name, data_type, not_null, primary_key), expected)| {
                name == expected.0
                    && data_type.eq_ignore_ascii_case(expected.1)
                    && *not_null == expected.2
                    && *primary_key == expected.3
            },
        )
    {
        return Err(GoalDeletionStoreError::DamagedSchema(table));
    }
    Ok(())
}
