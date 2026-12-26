//! Durable native-execution closure facts.
//!
//! The live supervisor owns process/runtime closure evidence.  This module
//! stores only the checked historical fact after the terminal execution row,
//! output ledger, and generated-package evidence are already part of the
//! caller's transaction.

use rusqlite::Connection;

use super::ExecutionStoreError;

/// The one canonical SQL authority for the schema-59 native closure fact.
///
/// The fact is immutable and keyed by the admitted execution.  The terminal
/// execution row remains the authority for outcome and generated-package
/// manifest data; those payloads are intentionally absent here.
pub(crate) const EXPECTED_TABLE_SQL: &str = "CREATE TABLE execution_native_closures (execution_id BLOB PRIMARY KEY NOT NULL REFERENCES executions(execution_id) CHECK(length(execution_id) = 16), workspace_id BLOB NOT NULL CHECK(length(workspace_id) = 16), activity_id BLOB NOT NULL CHECK(length(activity_id) = 16), request_digest BLOB NOT NULL CHECK(length(request_digest) = 32), before_revision INTEGER NOT NULL CHECK(before_revision >= 1), after_revision INTEGER NOT NULL CHECK(after_revision = before_revision + 1), process_disposition INTEGER NOT NULL CHECK(process_disposition IN (0, 1)), runtime_disposition INTEGER NOT NULL CHECK(runtime_disposition IN (0, 1)), output_sequence INTEGER NOT NULL CHECK(output_sequence >= 0), launch_kind INTEGER NOT NULL CHECK(launch_kind IN (0, 1, 2)), observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms >= 0), CHECK((launch_kind = 0 AND runtime_disposition = 0) OR (launch_kind IN (1, 2) AND runtime_disposition = 1)))";

const OBJECTS: [(&str, &str); 1] = [("table", "execution_native_closures")];

/// Create the schema-59 fact table in the caller's schema transaction.
pub(crate) fn create_schema(connection: &Connection) -> Result<(), ExecutionStoreError> {
    connection.execute_batch(EXPECTED_TABLE_SQL)?;
    Ok(())
}

pub(crate) const fn schema_objects() -> [(&'static str, &'static str); 1] {
    OBJECTS
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), ExecutionStoreError> {
    super::validate_schema_sql(
        connection,
        "table",
        "execution_native_closures",
        EXPECTED_TABLE_SQL,
    )?;
    super::validate_column_shape(
        connection,
        "execution_native_closures",
        &[
            ("execution_id", "BLOB", 1, 1),
            ("workspace_id", "BLOB", 1, 0),
            ("activity_id", "BLOB", 1, 0),
            ("request_digest", "BLOB", 1, 0),
            ("before_revision", "INTEGER", 1, 0),
            ("after_revision", "INTEGER", 1, 0),
            ("process_disposition", "INTEGER", 1, 0),
            ("runtime_disposition", "INTEGER", 1, 0),
            ("output_sequence", "INTEGER", 1, 0),
            ("launch_kind", "INTEGER", 1, 0),
            ("observed_at_ms", "INTEGER", 1, 0),
        ],
    )?;
    super::validate_foreign_keys(connection, "execution_native_closures", 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_round_trips_and_rejects_changed_shape() -> Result<(), Box<dyn std::error::Error>> {
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON; CREATE TABLE executions(execution_id BLOB PRIMARY KEY);",
        )?;
        create_schema(&connection)?;
        validate_schema(&connection)?;

        connection.execute("DROP TABLE execution_native_closures", [])?;
        connection.execute(
            "CREATE TABLE execution_native_closures(execution_id BLOB PRIMARY KEY)",
            [],
        )?;
        assert!(matches!(
            validate_schema(&connection),
            Err(ExecutionStoreError::CorruptRecord(
                "execution_native_closures"
            ))
        ));
        Ok(())
    }
}
