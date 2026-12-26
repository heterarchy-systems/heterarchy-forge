use super::{
    AGENT_ASSIGNMENT_OFFER_SEALS_NO_DELETE_TRIGGER_SQL,
    AGENT_ASSIGNMENT_OFFER_SEALS_NO_UPDATE_TRIGGER_SQL, AGENT_ASSIGNMENT_OFFER_SEALS_TABLE_SQL,
    AGENT_ASSIGNMENT_SOURCES_TABLE_SQL, AGENT_ASSIGNMENTS_ACTIVE_AGENT_INDEX_SQL,
    AGENT_ASSIGNMENTS_ACTIVE_NODE_INDEX_SQL, AGENT_ASSIGNMENTS_COPY_COLUMNS_SQL,
    AGENT_ASSIGNMENTS_TABLE_SQL, AGENT_ASSIGNMENTS_WORKSPACE_ACTIVITY_INDEX_SQL,
    AGENT_ASSIGNMENTS_WORKSPACE_STATE_INDEX_SQL, AgentAssignmentStoreError, Connection,
    MAX_SCHEMA_METADATA_ROWS, MAX_SCHEMA_SQL_BYTES, OptionalExtension, Transaction, params,
};

pub(crate) fn create_schema(connection: &Connection) -> Result<(), AgentAssignmentStoreError> {
    connection.execute_batch(AGENT_ASSIGNMENTS_TABLE_SQL)?;
    connection.execute_batch(AGENT_ASSIGNMENT_SOURCES_TABLE_SQL)?;
    create_assignment_indexes(connection)?;
    create_offer_seal_schema(connection)
}

pub(super) fn create_assignment_indexes(
    connection: &Connection,
) -> Result<(), AgentAssignmentStoreError> {
    connection.execute_batch(AGENT_ASSIGNMENTS_WORKSPACE_STATE_INDEX_SQL)?;
    connection.execute_batch(AGENT_ASSIGNMENTS_WORKSPACE_ACTIVITY_INDEX_SQL)?;
    connection.execute_batch(AGENT_ASSIGNMENTS_ACTIVE_NODE_INDEX_SQL)?;
    connection.execute_batch(AGENT_ASSIGNMENTS_ACTIVE_AGENT_INDEX_SQL)?;
    Ok(())
}

/// Migrate any legacy `agent_assignments` schema (pre-v42 without `credit_budget`
/// or v74..v77 with `origin_kind`/`home_receipt_id` and `home_handoff_acceptance_outcomes` FK)
/// into the canonical v78 shape inside the root migration transaction with
/// `foreign_keys = OFF` and `legacy_alter_table = ON`.
pub(crate) fn migrate_v78_schema(
    transaction: &Transaction<'_>,
) -> Result<(), AgentAssignmentStoreError> {
    let has_continuation_proposals: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'assignment_continuation_proposals')",
        [],
        |row| row.get(0),
    )?;
    if has_continuation_proposals {
        let has_continuation_rows: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM assignment_continuation_proposals)",
            [],
            |row| row.get(0),
        )?;
        if has_continuation_rows {
            return Err(AgentAssignmentStoreError::DamagedSchema(
                "assignment_continuation_proposals",
            ));
        }
    }
    transaction.execute_batch("DROP TRIGGER IF EXISTS agent_assignments_origin_immutable")?;
    let existing_sql: Option<String> = transaction
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'agent_assignments'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if existing_sql.is_none() {
        create_schema(transaction)?;
    } else {
        let mut statement = transaction.prepare("PRAGMA table_info(agent_assignments)")?;
        let columns: Vec<String> = statement
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<_, _>>()?;
        drop(statement);
        let has_credit_budget = columns.iter().any(|col| col == "credit_budget");
        let has_origin_kind = columns.iter().any(|col| col == "origin_kind");
        let has_home_receipt_id = columns.iter().any(|col| col == "home_receipt_id");
        let has_legacy_home_cols = has_origin_kind || has_home_receipt_id;
        if has_legacy_home_cols {
            if !has_origin_kind || !has_home_receipt_id {
                return Err(AgentAssignmentStoreError::DamagedSchema(
                    "agent_assignments",
                ));
            }
            let has_legacy_home_rows: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM agent_assignments WHERE origin_kind != 0 OR home_receipt_id IS NOT NULL)",
                [],
                |row| row.get(0),
            )?;
            if has_legacy_home_rows {
                return Err(AgentAssignmentStoreError::DamagedSchema(
                    "agent_assignments",
                ));
            }
        }
        let matches_canonical = existing_sql.as_deref().is_some_and(|actual| {
            schema_sql_matches(actual, AGENT_ASSIGNMENTS_TABLE_SQL)
                || schema_sql_matches(
                    actual,
                    &AGENT_ASSIGNMENTS_TABLE_SQL.replacen(
                        "CREATE TABLE agent_assignments (",
                        "CREATE TABLE \"agent_assignments\" (",
                        1,
                    ),
                )
        });
        if !has_credit_budget || has_legacy_home_cols || !matches_canonical {
            const STAGING_TABLE: &str = "agent_assignments_v78_migration";
            let create_sql = AGENT_ASSIGNMENTS_TABLE_SQL.replacen(
                "CREATE TABLE agent_assignments (",
                "CREATE TABLE agent_assignments_v78_migration (",
                1,
            );
            transaction.execute_batch(&create_sql)?;
            let select_cols = if has_credit_budget {
                AGENT_ASSIGNMENTS_COPY_COLUMNS_SQL.to_owned()
            } else {
                AGENT_ASSIGNMENTS_COPY_COLUMNS_SQL.replace(", credit_budget", ", NULL")
            };
            let copy_sql = format!(
                "INSERT INTO {STAGING_TABLE} ({AGENT_ASSIGNMENTS_COPY_COLUMNS_SQL}) \
                 SELECT {select_cols} FROM agent_assignments"
            );
            transaction.execute(&copy_sql, [])?;
            transaction.execute_batch("DROP TABLE agent_assignments")?;
            transaction.execute_batch(&format!(
                "ALTER TABLE {STAGING_TABLE} RENAME TO agent_assignments"
            ))?;
            create_assignment_indexes(transaction)?;
        }
    }
    let has_offer_seals: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'agent_assignment_offer_seals')",
        [],
        |row| row.get(0),
    )?;
    if !has_offer_seals {
        create_offer_seal_schema(transaction)?;
    }
    Ok(())
}

pub(crate) fn create_offer_seal_schema(
    connection: &Connection,
) -> Result<(), AgentAssignmentStoreError> {
    connection.execute_batch(AGENT_ASSIGNMENT_OFFER_SEALS_TABLE_SQL)?;
    connection.execute_batch(AGENT_ASSIGNMENT_OFFER_SEALS_NO_UPDATE_TRIGGER_SQL)?;
    connection.execute_batch(AGENT_ASSIGNMENT_OFFER_SEALS_NO_DELETE_TRIGGER_SQL)?;
    Ok(())
}

pub(crate) const fn schema_objects() -> [(&'static str, &'static str); 9] {
    [
        ("table", "agent_assignments"),
        ("table", "agent_assignment_sources"),
        ("index", "agent_assignments_workspace_state_idx"),
        ("index", "agent_assignments_workspace_activity_idx"),
        ("index", "agent_assignments_active_node_idx"),
        ("index", "agent_assignments_active_agent_idx"),
        ("table", "agent_assignment_offer_seals"),
        ("trigger", "agent_assignment_offer_seals_no_update"),
        ("trigger", "agent_assignment_offer_seals_no_delete"),
    ]
}

pub(crate) fn validate_schema(connection: &Connection) -> Result<(), AgentAssignmentStoreError> {
    validate_schema_objects(connection)?;
    validate_schema_columns(connection)?;
    validate_schema_foreign_keys(connection)?;
    validate_offer_seal_schema(connection)
}

pub(super) fn validate_schema_objects(
    connection: &Connection,
) -> Result<(), AgentAssignmentStoreError> {
    validate_schema_objects_with(connection, AGENT_ASSIGNMENTS_TABLE_SQL)
}

pub(super) fn validate_schema_objects_with(
    connection: &Connection,
    expected_table_sql: &str,
) -> Result<(), AgentAssignmentStoreError> {
    for (kind, name, expected) in [
        ("table", "agent_assignments", expected_table_sql),
        (
            "table",
            "agent_assignment_sources",
            AGENT_ASSIGNMENT_SOURCES_TABLE_SQL,
        ),
        (
            "index",
            "agent_assignments_workspace_state_idx",
            AGENT_ASSIGNMENTS_WORKSPACE_STATE_INDEX_SQL,
        ),
        (
            "index",
            "agent_assignments_workspace_activity_idx",
            AGENT_ASSIGNMENTS_WORKSPACE_ACTIVITY_INDEX_SQL,
        ),
        (
            "index",
            "agent_assignments_active_node_idx",
            AGENT_ASSIGNMENTS_ACTIVE_NODE_INDEX_SQL,
        ),
        (
            "index",
            "agent_assignments_active_agent_idx",
            AGENT_ASSIGNMENTS_ACTIVE_AGENT_INDEX_SQL,
        ),
    ] {
        let actual: Option<String> = connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
                params![kind, name],
                |row| row.get(0),
            )
            .optional()?;
        let Some(actual) = actual else {
            return Err(AgentAssignmentStoreError::DamagedSchema(name));
        };
        validate_sql_length(name, &actual)?;
        // SQLite quotes the destination table name after a canonical rebuild.
        // Accept only this exact identifier spelling, preserving every column,
        // constraint and literal comparison in the normal schema check.
        let renamed_assignment_matches = name == "agent_assignments"
            && schema_sql_matches(
                &actual,
                &expected.replacen(
                    "CREATE TABLE agent_assignments (",
                    "CREATE TABLE \"agent_assignments\" (",
                    1,
                ),
            );
        if !schema_sql_matches(&actual, expected) && !renamed_assignment_matches {
            return Err(AgentAssignmentStoreError::DamagedSchema(name));
        }
    }
    Ok(())
}

pub(super) fn validate_schema_columns(
    connection: &Connection,
) -> Result<(), AgentAssignmentStoreError> {
    validate_columns(
        connection,
        "agent_assignments",
        &[
            ("assignment_id", "BLOB", 1, 1),
            ("workspace_id", "BLOB", 1, 0),
            ("activity_id", "BLOB", 1, 0),
            ("goal_id", "BLOB", 1, 0),
            ("goal_created_at_ms", "INTEGER", 1, 0),
            ("goal_revision", "INTEGER", 1, 0),
            ("dag_revision", "INTEGER", 1, 0),
            ("dag_head_revision", "INTEGER", 1, 0),
            ("node_id", "BLOB", 1, 0),
            ("node_revision", "INTEGER", 1, 0),
            ("coordinator_agent_id", "BLOB", 1, 0),
            ("coordinator_session_id", "BLOB", 1, 0),
            ("coordinator_principal_kind", "INTEGER", 1, 0),
            ("coordinator_principal_id", "BLOB", 0, 0),
            ("coordinator_revision", "INTEGER", 1, 0),
            ("target_agent_id", "BLOB", 1, 0),
            ("target_session_id", "BLOB", 1, 0),
            ("target_principal_kind", "INTEGER", 1, 0),
            ("target_principal_id", "BLOB", 0, 0),
            ("target_agent_revision", "INTEGER", 1, 0),
            ("state", "INTEGER", 1, 0),
            ("cancellation_requested", "INTEGER", 1, 0),
            ("report", "TEXT", 0, 0),
            ("worktree_root_fingerprint", "BLOB", 0, 0),
            ("worktree_repository_fingerprint", "BLOB", 0, 0),
            ("worktree_baseline", "BLOB", 0, 0),
            ("reviewed_agent_id", "BLOB", 0, 0),
            ("reviewed_session_id", "BLOB", 0, 0),
            ("reviewed_principal_kind", "INTEGER", 0, 0),
            ("reviewed_principal_id", "BLOB", 0, 0),
            ("reviewed_revision", "INTEGER", 0, 0),
            ("created_at_ms", "INTEGER", 1, 0),
            ("updated_at_ms", "INTEGER", 1, 0),
            ("revision", "INTEGER", 1, 0),
            ("credit_budget", "INTEGER", 0, 0),
        ],
    )?;
    validate_columns(
        connection,
        "agent_assignment_sources",
        &[
            ("assignment_id", "BLOB", 1, 1),
            ("ordinal", "INTEGER", 1, 2),
            ("source_kind", "INTEGER", 1, 0),
            ("source_url", "TEXT", 0, 0),
            ("provenance_kind", "INTEGER", 0, 0),
            ("provenance_id", "BLOB", 0, 0),
        ],
    )
}

pub(super) fn validate_schema_foreign_keys(
    connection: &Connection,
) -> Result<(), AgentAssignmentStoreError> {
    validate_foreign_keys(
        connection,
        "agent_assignments",
        &[
            ("workspace", "workspace_id"),
            ("activities", "activity_id"),
            ("goals", "goal_id"),
            ("agent_instances", "coordinator_agent_id"),
            ("agent_instances", "target_agent_id"),
            ("agent_instances", "reviewed_agent_id"),
        ],
    )?;
    validate_foreign_keys(
        connection,
        "agent_assignment_sources",
        &[("agent_assignments", "assignment_id")],
    )?;
    Ok(())
}

pub(super) fn validate_sql_length(
    name: &'static str,
    sql: &str,
) -> Result<(), AgentAssignmentStoreError> {
    let bytes = sql.len();
    if bytes > MAX_SCHEMA_SQL_BYTES {
        return Err(AgentAssignmentStoreError::SchemaSqlTooLarge {
            object: name,
            actual: bytes,
            maximum: MAX_SCHEMA_SQL_BYTES,
        });
    }
    Ok(())
}

pub(super) fn schema_sql_matches(actual: &str, expected: &str) -> bool {
    actual
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| byte.to_ascii_lowercase())
        .eq(expected
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .map(|byte| byte.to_ascii_lowercase()))
}

pub(super) fn validate_offer_seal_schema(
    connection: &Connection,
) -> Result<(), AgentAssignmentStoreError> {
    for (kind, name, expected) in [
        (
            "table",
            "agent_assignment_offer_seals",
            AGENT_ASSIGNMENT_OFFER_SEALS_TABLE_SQL,
        ),
        (
            "trigger",
            "agent_assignment_offer_seals_no_update",
            AGENT_ASSIGNMENT_OFFER_SEALS_NO_UPDATE_TRIGGER_SQL,
        ),
        (
            "trigger",
            "agent_assignment_offer_seals_no_delete",
            AGENT_ASSIGNMENT_OFFER_SEALS_NO_DELETE_TRIGGER_SQL,
        ),
    ] {
        let actual: Option<String> = connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type = ?1 AND name = ?2",
                params![kind, name],
                |row| row.get(0),
            )
            .optional()?;
        let Some(actual) = actual else {
            return Err(AgentAssignmentStoreError::DamagedSchema(name));
        };
        validate_sql_length(name, &actual)?;
        if !schema_sql_matches(&actual, expected) {
            return Err(AgentAssignmentStoreError::DamagedSchema(name));
        }
    }
    validate_columns(
        connection,
        "agent_assignment_offer_seals",
        &[
            ("workspace_id", "BLOB", 1, 1),
            ("activity_id", "BLOB", 1, 2),
            ("assignment_id", "BLOB", 1, 3),
            ("authority_kind", "INTEGER", 1, 0),
            ("coordinator_agent_id", "BLOB", 0, 0),
            ("coordinator_session_id", "BLOB", 0, 0),
            ("expected_coordinator_revision", "INTEGER", 0, 0),
            ("sealed_at_ms", "INTEGER", 1, 0),
        ],
    )?;
    validate_exact_foreign_keys(
        connection,
        "agent_assignment_offer_seals",
        &[("workspace", "workspace_id"), ("activities", "activity_id")],
    )
}

pub(super) fn validate_exact_foreign_keys(
    connection: &Connection,
    table: &'static str,
    expected: &[(&str, &str)],
) -> Result<(), AgentAssignmentStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA foreign_key_list({table})"))?;
    let actual = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(2)?, row.get::<_, String>(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if actual.len() != expected.len()
        || !expected.iter().all(|expected| {
            actual
                .iter()
                .any(|actual| actual.0 == expected.0 && actual.1 == expected.1)
        })
    {
        return Err(AgentAssignmentStoreError::DamagedSchema(table));
    }
    Ok(())
}

pub(super) fn validate_columns(
    connection: &Connection,
    table: &'static str,
    expected: &[(&str, &str, i64, i64)],
) -> Result<(), AgentAssignmentStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = statement.query([])?;
    let mut actual = Vec::new();
    while let Some(row) = rows.next()? {
        if actual.len() >= MAX_SCHEMA_METADATA_ROWS {
            return Err(AgentAssignmentStoreError::SchemaMetadataTooLarge { object: table });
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
                    && data_type == expected.1
                    && *not_null == expected.2
                    && *primary_key == expected.3
            },
        )
    {
        return Err(AgentAssignmentStoreError::DamagedSchema(table));
    }
    Ok(())
}

pub(super) fn validate_foreign_keys(
    connection: &Connection,
    table: &'static str,
    expected: &[(&str, &str)],
) -> Result<(), AgentAssignmentStoreError> {
    let mut statement = connection.prepare(&format!("PRAGMA foreign_key_list({table})"))?;
    let actual = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(2)?, row.get::<_, String>(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if !expected.iter().all(|expected| {
        actual
            .iter()
            .any(|actual| actual.0 == expected.0 && actual.1 == expected.1)
    }) {
        return Err(AgentAssignmentStoreError::DamagedSchema(table));
    }
    Ok(())
}
