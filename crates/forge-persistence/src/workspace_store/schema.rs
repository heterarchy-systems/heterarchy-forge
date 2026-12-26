//! Which Workspace databases this build accepts, and how it creates new ones.
//!
//! Registration owns two tables. Version 79 files also hold tables of removed
//! features; those are never read, altered or cleaned.

use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OptionalExtension, TransactionBehavior, params};

use super::WorkspaceStoreError;
use crate::schema_sql::schema_sql_matches;

/// Marker for Workspace databases, distinct from the Global Registry marker.
pub(super) const WORKSPACE_APPLICATION_ID: i64 = 0x4846_5753;
pub(super) const SCHEMA_VERSION: i64 = 80;
const OLDEST_ACCEPTED_SCHEMA_VERSION: i64 = 79;
pub(super) const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TABLE_SQL_BYTES: i64 = 16 * 1024;

const WORKSPACE_TABLE_SQL: &str = "CREATE TABLE workspace (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), workspace_id BLOB NOT NULL UNIQUE CHECK(length(workspace_id) = 16), location_id BLOB NOT NULL CHECK(length(location_id) = 16), root_path BLOB NOT NULL, root_fingerprint BLOB NOT NULL CHECK(length(root_fingerprint) = 16), created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0), updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= 0), revision INTEGER NOT NULL CHECK(revision >= 1))";
const ROOT_BINDING_TABLE_SQL: &str = "CREATE TABLE workspace_root_binding (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), workspace_id BLOB NOT NULL UNIQUE REFERENCES workspace(workspace_id) CHECK(length(workspace_id) = 16), fingerprint_version INTEGER NOT NULL CHECK(fingerprint_version = 2), volume_identity_kind INTEGER NOT NULL CHECK(volume_identity_kind IN (1, 2, 3)), volume_identity BLOB NOT NULL CHECK((volume_identity_kind = 1 AND length(volume_identity) = 16) OR (volume_identity_kind = 2 AND length(volume_identity) = 8) OR (volume_identity_kind = 3 AND length(volume_identity) = 8)), root_inode_le BLOB NOT NULL CHECK(length(root_inode_le) = 8))";

/// Accept an existing database, or create the schema in an empty one. A
/// refused file is not written to.
pub(super) fn open_or_create(connection: &mut Connection) -> Result<(), WorkspaceStoreError> {
    match open_existing(connection) {
        Err(WorkspaceStoreError::FreshDatabase) => {
            configure_connection(connection)?;
            create_schema(connection)
        }
        result => result,
    }
}

pub(super) fn open_existing(connection: &Connection) -> Result<(), WorkspaceStoreError> {
    validate_existing(connection)?;
    configure_connection(connection)
}

/// Accept only an owned version 79 or 80 database whose two registration
/// tables have the expected definition.
pub(super) fn validate_existing(connection: &Connection) -> Result<(), WorkspaceStoreError> {
    let application_id: i64 =
        pragma(connection, "application_id").map_err(|error| match error {
            WorkspaceStoreError::Sqlite(source)
                if source.sqlite_error_code() == Some(ErrorCode::NotADatabase) =>
            {
                WorkspaceStoreError::UnownedDatabase
            }
            other => other,
        })?;
    let version: i64 = pragma(connection, "user_version")?;
    if application_id == 0 {
        let empty: bool = connection.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)",
            [],
            |row| row.get(0),
        )?;
        return Err(if version == 0 && empty {
            WorkspaceStoreError::FreshDatabase
        } else {
            WorkspaceStoreError::UnownedDatabase
        });
    }
    if application_id != WORKSPACE_APPLICATION_ID {
        return Err(WorkspaceStoreError::DatabaseOwnershipMismatch {
            actual: application_id,
            expected: WORKSPACE_APPLICATION_ID,
        });
    }
    if !(OLDEST_ACCEPTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&version) {
        return Err(WorkspaceStoreError::UnsupportedSchemaVersion {
            actual: version,
            oldest: OLDEST_ACCEPTED_SCHEMA_VERSION,
            newest: SCHEMA_VERSION,
        });
    }
    validate_table(connection, "workspace", WORKSPACE_TABLE_SQL)?;
    validate_table(connection, "workspace_root_binding", ROOT_BINDING_TABLE_SQL)
}

fn validate_table(
    connection: &Connection,
    table: &'static str,
    expected: &str,
) -> Result<(), WorkspaceStoreError> {
    let stored: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_schema
             WHERE type = 'table' AND name = ?1 AND length(CAST(sql AS BLOB)) <= ?2",
            params![table, MAX_TABLE_SQL_BYTES],
            |row| row.get(0),
        )
        .optional()?;
    if stored.is_some_and(|sql| schema_sql_matches(&sql, expected)) {
        Ok(())
    } else {
        Err(WorkspaceStoreError::DamagedSchema {
            detail: format!("table {table} is missing or its definition differs"),
        })
    }
}

fn create_schema(connection: &mut Connection) -> Result<(), WorkspaceStoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Another process may have created the schema since the first check.
    match validate_existing(&transaction) {
        Err(WorkspaceStoreError::FreshDatabase) => {}
        result => return result,
    }
    transaction.pragma_update(None, "application_id", WORKSPACE_APPLICATION_ID)?;
    transaction.execute_batch(WORKSPACE_TABLE_SQL)?;
    transaction.execute_batch(ROOT_BINDING_TABLE_SQL)?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(())
}

fn configure_connection(connection: &Connection) -> Result<(), WorkspaceStoreError> {
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.pragma_update(None, "foreign_keys", true)?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    // SQLite can keep an old setting without an error, so read each one back.
    let journal_mode: String = pragma(connection, "journal_mode")?;
    let foreign_keys: i64 = pragma(connection, "foreign_keys")?;
    let synchronous: i64 = pragma(connection, "synchronous")?;
    for (setting, actual, expected) in [
        ("journal_mode", journal_mode.to_ascii_lowercase(), "wal"),
        ("foreign_keys", foreign_keys.to_string(), "1"),
        ("synchronous", synchronous.to_string(), "2"),
    ] {
        if actual != expected {
            return Err(WorkspaceStoreError::UnhealthyConfiguration {
                setting,
                actual,
                expected,
            });
        }
    }
    Ok(())
}

fn pragma<T: rusqlite::types::FromSql>(
    connection: &Connection,
    name: &str,
) -> Result<T, WorkspaceStoreError> {
    Ok(connection.pragma_query_value(None, name, |row| row.get(0))?)
}
