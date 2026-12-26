#[cfg(test)]
use super::EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL_V30;
use super::{
    Connection, EXPECTED_EXECUTION_COMMAND_EVIDENCE_TABLE_SQL,
    EXPECTED_EXECUTION_GENERATED_ARTIFACTS_TABLE_SQL, EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL,
    EXPECTED_EXECUTION_PROVENANCE_TABLE_SQL, EXPECTED_EXECUTIONS_ACTIVITY_INDEX_SQL,
    EXPECTED_EXECUTIONS_STATE_INDEX_SQL, EXPECTED_EXECUTIONS_TABLE_SQL, ExecutionStoreError,
    OptionalExtension, Transaction, params,
};

pub(crate) fn create_schema(connection: &Connection) -> Result<(), ExecutionStoreError> {
    for ddl in [
        EXPECTED_EXECUTIONS_TABLE_SQL,
        EXPECTED_EXECUTIONS_ACTIVITY_INDEX_SQL,
        EXPECTED_EXECUTIONS_STATE_INDEX_SQL,
        EXPECTED_EXECUTION_PROVENANCE_TABLE_SQL,
        EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL,
        EXPECTED_EXECUTION_COMMAND_EVIDENCE_TABLE_SQL,
        EXPECTED_EXECUTION_GENERATED_ARTIFACTS_TABLE_SQL,
    ] {
        connection.execute_batch(ddl)?;
    }
    Ok(())
}

pub(crate) fn schema_objects() -> [(&'static str, &'static str); 7] {
    [
        ("table", "executions"),
        ("index", "executions_activity_created_idx"),
        ("index", "executions_state_updated_idx"),
        ("table", "execution_provenance"),
        ("table", "execution_command_evidence"),
        ("table", "execution_generated_artifacts"),
        ("table", "execution_output_events"),
    ]
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), ExecutionStoreError> {
    validate_schema_with_provenance(
        connection,
        EXPECTED_EXECUTION_PROVENANCE_TABLE_SQL,
        EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL,
        true,
        true,
    )
}

#[cfg(test)]
pub(super) fn validate_schema_v30(connection: &Connection) -> Result<(), ExecutionStoreError> {
    validate_schema_with_provenance(
        connection,
        EXPECTED_EXECUTION_PROVENANCE_TABLE_SQL,
        EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL_V30,
        true,
        true,
    )
}

pub(super) fn validate_schema_with_provenance(
    connection: &Connection,
    expected_provenance: &str,
    expected_output_events: &str,
    include_session: bool,
    include_extensions: bool,
) -> Result<(), ExecutionStoreError> {
    validate_schema_sql(
        connection,
        "table",
        "executions",
        EXPECTED_EXECUTIONS_TABLE_SQL,
    )?;
    validate_schema_sql(
        connection,
        "index",
        "executions_activity_created_idx",
        EXPECTED_EXECUTIONS_ACTIVITY_INDEX_SQL,
    )?;
    validate_schema_sql(
        connection,
        "index",
        "executions_state_updated_idx",
        EXPECTED_EXECUTIONS_STATE_INDEX_SQL,
    )?;
    validate_table_columns(connection)?;
    validate_index_columns(
        connection,
        "executions_activity_created_idx",
        &["activity_id", "created_at_ms", "execution_id"],
    )?;
    validate_index_columns(
        connection,
        "executions_state_updated_idx",
        &["state", "updated_at_ms", "execution_id"],
    )?;
    validate_foreign_keys(connection, "executions", 2)?;
    validate_schema_sql(
        connection,
        "table",
        "execution_provenance",
        expected_provenance,
    )?;
    validate_provenance_columns(connection, include_session)?;
    validate_foreign_keys(connection, "execution_provenance", 8)?;
    if include_extensions {
        validate_schema_sql(
            connection,
            "table",
            "execution_command_evidence",
            EXPECTED_EXECUTION_COMMAND_EVIDENCE_TABLE_SQL,
        )?;
        validate_command_evidence_columns(connection)?;
        validate_foreign_keys(connection, "execution_command_evidence", 1)?;
        validate_schema_sql(
            connection,
            "table",
            "execution_generated_artifacts",
            EXPECTED_EXECUTION_GENERATED_ARTIFACTS_TABLE_SQL,
        )?;
        validate_generated_artifact_columns(connection)?;
        validate_foreign_keys(connection, "execution_generated_artifacts", 2)?;
    }
    validate_schema_sql(
        connection,
        "table",
        "execution_output_events",
        expected_output_events,
    )?;
    validate_output_event_columns(connection)?;
    validate_foreign_keys(connection, "execution_output_events", 1)
}

/// Rebuild the v30 output-event table with the strict v31 gap-shape checks.
/// Rows are copied through the current table's constraints, so malformed
/// legacy gap metadata aborts the caller-owned transaction before the legacy
/// table can be dropped.
pub(crate) fn migrate_output_events_to_v31(
    transaction: &Transaction<'_>,
) -> Result<(), ExecutionStoreError> {
    transaction.execute(
        "ALTER TABLE execution_output_events RENAME TO execution_output_events_v30",
        [],
    )?;
    transaction.execute_batch(EXPECTED_EXECUTION_OUTPUT_EVENTS_TABLE_SQL)?;
    transaction.execute(
        "INSERT INTO execution_output_events (
            execution_id, sequence, event_kind, stream, bytes,
            first_missing, last_missing, omitted_bytes, omitted_chunks, gap_cause
         )
         SELECT execution_id, sequence, event_kind, stream, bytes,
            first_missing, last_missing, omitted_bytes, omitted_chunks, gap_cause
         FROM execution_output_events_v30
         ORDER BY execution_id, sequence",
        [],
    )?;
    transaction.execute("DROP TABLE execution_output_events_v30", [])?;
    Ok(())
}

pub(super) fn validate_schema_sql(
    connection: &Connection,
    object_type: &'static str,
    name: &'static str,
    expected: &str,
) -> Result<(), ExecutionStoreError> {
    let sql: Option<String> = connection
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
            params![object_type, name],
            |row| row.get(0),
        )
        .optional()?;
    let sql = sql.ok_or(ExecutionStoreError::CorruptRecord(name))?;
    if normalized_sql(&sql) == normalized_sql(expected) {
        Ok(())
    } else {
        Err(ExecutionStoreError::CorruptRecord(name))
    }
}

pub(super) fn normalized_sql(value: &str) -> String {
    value
        .chars()
        .filter(|value| !value.is_whitespace())
        .collect()
}

pub(super) type ColumnShape = (&'static str, &'static str, i64, i64);

pub(super) fn validate_table_columns(connection: &Connection) -> Result<(), ExecutionStoreError> {
    const EXPECTED: &[ColumnShape] = &[
        ("execution_id", "BLOB", 1, 1),
        ("workspace_id", "BLOB", 1, 0),
        ("activity_id", "BLOB", 1, 0),
        ("state", "INTEGER", 1, 0),
        ("mode", "INTEGER", 1, 0),
        ("request_digest", "BLOB", 1, 0),
        ("cwd", "BLOB", 0, 0),
        ("timeout_ms", "INTEGER", 1, 0),
        ("output_limit", "INTEGER", 1, 0),
        ("workspace_read", "INTEGER", 1, 0),
        ("workspace_write", "INTEGER", 1, 0),
        ("network", "INTEGER", 1, 0),
        ("exit_code", "INTEGER", 0, 0),
        ("signal", "INTEGER", 0, 0),
        ("duration_ms", "INTEGER", 0, 0),
        ("stdout", "BLOB", 0, 0),
        ("stdout_total_bytes", "INTEGER", 0, 0),
        ("stdout_truncated", "INTEGER", 0, 0),
        ("stderr", "BLOB", 0, 0),
        ("stderr_total_bytes", "INTEGER", 0, 0),
        ("stderr_truncated", "INTEGER", 0, 0),
        ("failure_code", "INTEGER", 0, 0),
        ("created_at_ms", "INTEGER", 1, 0),
        ("updated_at_ms", "INTEGER", 1, 0),
        ("revision", "INTEGER", 1, 0),
    ];
    let mut statement = connection.prepare("PRAGMA table_info(executions)")?;
    let mut rows = statement.query([])?;
    let mut actual = Vec::new();
    while let Some(row) = rows.next()? {
        if actual.len() >= 32 {
            return Err(ExecutionStoreError::CorruptRecord("executions"));
        }
        actual.push((
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(5)?,
        ));
    }
    if actual.len() == EXPECTED.len()
        && actual.iter().zip(EXPECTED).all(|(actual, expected)| {
            actual.0 == expected.0
                && actual.1 == expected.1
                && actual.2 == expected.2
                && actual.3 == expected.3
        })
    {
        Ok(())
    } else {
        Err(ExecutionStoreError::CorruptRecord("executions"))
    }
}

pub(super) fn validate_provenance_columns(
    connection: &Connection,
    include_session: bool,
) -> Result<(), ExecutionStoreError> {
    const EXPECTED_V29: &[ColumnShape] = &[
        ("execution_id", "BLOB", 1, 1),
        ("agent_id", "BLOB", 1, 0),
        ("agent_revision", "INTEGER", 1, 0),
        ("principal_kind", "INTEGER", 1, 0),
        ("principal_id", "BLOB", 0, 0),
        ("goal_id", "BLOB", 1, 0),
        ("goal_revision", "INTEGER", 1, 0),
        ("dag_revision", "INTEGER", 1, 0),
        ("node_id", "BLOB", 1, 0),
        ("node_revision", "INTEGER", 1, 0),
        ("command_id", "TEXT", 1, 0),
    ];
    const EXPECTED_V30: &[ColumnShape] = &[
        ("execution_id", "BLOB", 1, 1),
        ("agent_id", "BLOB", 1, 0),
        ("agent_revision", "INTEGER", 1, 0),
        ("principal_kind", "INTEGER", 1, 0),
        ("principal_id", "BLOB", 0, 0),
        ("goal_id", "BLOB", 1, 0),
        ("goal_revision", "INTEGER", 1, 0),
        ("dag_revision", "INTEGER", 1, 0),
        ("node_id", "BLOB", 1, 0),
        ("node_revision", "INTEGER", 1, 0),
        ("command_id", "TEXT", 1, 0),
        ("session_id", "BLOB", 0, 0),
    ];
    let expected = if include_session {
        EXPECTED_V30
    } else {
        EXPECTED_V29
    };
    let mut statement = connection.prepare("PRAGMA table_info(execution_provenance)")?;
    let mut rows = statement.query([])?;
    let mut actual = Vec::new();
    while let Some(row) = rows.next()? {
        if actual.len() >= expected.len() {
            return Err(ExecutionStoreError::CorruptRecord("execution_provenance"));
        }
        actual.push((
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(5)?,
        ));
    }
    if actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(actual, expected)| {
            actual.0 == expected.0
                && actual.1 == expected.1
                && actual.2 == expected.2
                && actual.3 == expected.3
        })
    {
        Ok(())
    } else {
        Err(ExecutionStoreError::CorruptRecord("execution_provenance"))
    }
}

pub(super) fn validate_command_evidence_columns(
    connection: &Connection,
) -> Result<(), ExecutionStoreError> {
    const EXPECTED: &[ColumnShape] = &[
        ("execution_id", "BLOB", 1, 1),
        ("command_class", "INTEGER", 1, 0),
        ("catalog_fingerprint", "BLOB", 1, 0),
    ];
    validate_column_shape(connection, "execution_command_evidence", EXPECTED)
}

pub(super) fn validate_generated_artifact_columns(
    connection: &Connection,
) -> Result<(), ExecutionStoreError> {
    const EXPECTED: &[ColumnShape] = &[
        ("execution_id", "BLOB", 1, 1),
        ("workspace_id", "BLOB", 1, 0),
        ("artifact_kind", "INTEGER", 1, 0),
        ("content_hash", "BLOB", 1, 0),
        ("byte_count", "INTEGER", 1, 0),
    ];
    validate_column_shape(connection, "execution_generated_artifacts", EXPECTED)
}

pub(super) fn validate_column_shape(
    connection: &Connection,
    table: &'static str,
    expected: &[ColumnShape],
) -> Result<(), ExecutionStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = statement.query([])?;
    let mut actual = Vec::new();
    while let Some(row) = rows.next()? {
        if actual.len() >= expected.len() {
            return Err(ExecutionStoreError::CorruptRecord(table));
        }
        actual.push((
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(5)?,
        ));
    }
    if actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(actual, expected)| {
            actual.0 == expected.0
                && actual.1 == expected.1
                && actual.2 == expected.2
                && actual.3 == expected.3
        })
    {
        Ok(())
    } else {
        Err(ExecutionStoreError::CorruptRecord(table))
    }
}

pub(super) fn validate_output_event_columns(
    connection: &Connection,
) -> Result<(), ExecutionStoreError> {
    const EXPECTED: &[ColumnShape] = &[
        ("execution_id", "BLOB", 1, 1),
        ("sequence", "INTEGER", 1, 2),
        ("event_kind", "INTEGER", 1, 0),
        ("stream", "INTEGER", 0, 0),
        ("bytes", "BLOB", 0, 0),
        ("first_missing", "INTEGER", 0, 0),
        ("last_missing", "INTEGER", 0, 0),
        ("omitted_bytes", "INTEGER", 0, 0),
        ("omitted_chunks", "INTEGER", 0, 0),
        ("gap_cause", "INTEGER", 0, 0),
    ];
    let mut statement = connection.prepare("PRAGMA table_info(execution_output_events)")?;
    let mut rows = statement.query([])?;
    let mut actual = Vec::new();
    while let Some(row) = rows.next()? {
        if actual.len() >= EXPECTED.len() {
            return Err(ExecutionStoreError::CorruptRecord(
                "execution_output_events",
            ));
        }
        actual.push((
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(5)?,
        ));
    }
    if actual.len() == EXPECTED.len()
        && actual.iter().zip(EXPECTED).all(|(actual, expected)| {
            actual.0 == expected.0
                && actual.1 == expected.1
                && actual.2 == expected.2
                && actual.3 == expected.3
        })
    {
        Ok(())
    } else {
        Err(ExecutionStoreError::CorruptRecord(
            "execution_output_events",
        ))
    }
}

pub(super) fn validate_index_columns(
    connection: &Connection,
    index: &'static str,
    expected: &[&str],
) -> Result<(), ExecutionStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA index_info({index})"))?;
    let mut rows = statement.query([])?;
    let mut actual = Vec::new();
    while let Some(row) = rows.next()? {
        if actual.len() >= 16 {
            return Err(ExecutionStoreError::CorruptRecord(index));
        }
        actual.push(row.get::<_, String>(2)?);
    }
    if actual
        .iter()
        .map(String::as_str)
        .eq(expected.iter().copied())
    {
        Ok(())
    } else {
        Err(ExecutionStoreError::CorruptRecord(index))
    }
}

pub(super) fn validate_foreign_keys(
    connection: &Connection,
    table: &'static str,
    expected: usize,
) -> Result<(), ExecutionStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA foreign_key_list({table})"))?;
    if statement.query_map([], |_| Ok(()))?.count() == expected {
        Ok(())
    } else {
        Err(ExecutionStoreError::CorruptRecord(table))
    }
}
